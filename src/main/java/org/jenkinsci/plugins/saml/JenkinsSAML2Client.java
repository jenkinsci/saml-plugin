package org.jenkinsci.plugins.saml;

import hudson.ExtensionList;
import java.util.logging.Level;
import java.util.logging.Logger;
import jenkins.model.Jenkins;
import org.apache.commons.text.StringEscapeUtils;
import org.apache.velocity.context.Context;
import org.opensaml.messaging.context.MessageContext;
import org.opensaml.messaging.encoder.MessageEncodingException;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.pac4j.saml.client.SAML2Client;
import org.pac4j.saml.config.SAML2Configuration;
import org.pac4j.saml.context.SAML2MessageContext;
import org.pac4j.saml.crypto.SignatureSigningParametersProvider;
import org.pac4j.saml.exceptions.SAMLException;
import org.pac4j.saml.replay.InMemoryReplayCacheProvider;
import org.pac4j.saml.replay.ReplayCacheProvider;
import org.pac4j.saml.sso.impl.SAML2WebSSOMessageSender;
import org.pac4j.saml.transport.Pac4jHTTPPostEncoder;
import org.pac4j.saml.transport.Pac4jSAMLResponse;
import org.pac4j.saml.util.SAML2Utils;
import org.pac4j.saml.util.VelocityEngineFactory;

/**
 * This override of the base {@link SAML2Client} is needed to:
 * <ul>
 *   <li>Fix SECURITY-3613 by setting up a replay cache which is static to all client instances.
 *   <li>Inject {@code jenkinsRootUrl} into the Velocity context so the
 *       {@code saml2-post-binding.vm} template override can build an absolute form action URL
 *       pointing at {@link SamlIdpProxyAction}.
 * </ul>
 */
public class JenkinsSAML2Client extends SAML2Client {

    private static final Logger LOGGER = Logger.getLogger(JenkinsSAML2Client.class.getName());

    static final ReplayCacheProvider REPLAY_CACHE = getProvider();

    public JenkinsSAML2Client(SAML2Configuration config) {
        super(config);
    }

    @Override
    protected void initSAMLReplayCache(boolean forceReinit) {
        replayCache = REPLAY_CACHE;
    }

    @Override
    protected void initWebSSOMessageSender(boolean forceReinit) {
        if (webSsoMessageSender == null || forceReinit) {
            webSsoMessageSender = new JenkinsRootUrlInjectingSender(
                    this.signatureSigningParametersProvider,
                    this.configuration.getAuthnRequestBindingType(),
                    true,
                    this.configuration.isAuthnRequestSigned());
        }
    }

    private static ReplayCacheProvider getProvider() {
        var providers = ExtensionList.lookup(JenkinsReplayCacheProvider.class);
        if (providers.isEmpty()) {
            // Default if no extension is registered
            return new InMemoryReplayCacheProvider();
        }
        if (providers.size() > 1) {
            LOGGER.fine(() -> String.format(
                    "There is more than one JenkinsReplayCacheProvider extension registered. "
                            + "Picking [%s] as it's first one in the extensions list.",
                    providers.get(0).getClass().getName()));
        }
        return providers.get(0).getProvider();
    }

    /**
     * Extends {@link SAML2WebSSOMessageSender} to use {@link JenkinsRootUrlPostEncoder}
     * for the POST binding, injecting {@code jenkinsRootUrl} into the Velocity context.
     */
    private static class JenkinsRootUrlInjectingSender extends SAML2WebSSOMessageSender {

        JenkinsRootUrlInjectingSender(
                SignatureSigningParametersProvider signingProvider,
                String destinationBindingType,
                boolean signErrorResponses,
                boolean isRequestSigned) {
            super(signingProvider, destinationBindingType, signErrorResponses, isRequestSigned);
        }

        @Override
        public void sendMessage(SAML2MessageContext context, AuthnRequest request, Object relayState) {
            // For POST binding, replace the encoder with one that injects jenkinsRootUrl.
            if (SAMLConstants.SAML2_POST_BINDING_URI.equals(destinationBindingType)) {
                var adapter = context.getProfileRequestContextOutboundMessageTransportResponse();
                var encoder = new JenkinsRootUrlPostEncoder(adapter);
                encoder.setVelocityEngine(VelocityEngineFactory.getEngine());
                try {
                    // Invoke outbound handlers (signing, destination) on the message context.
                    var spDescriptor = context.getSPSSODescriptor();
                    var idpDescriptor = context.getIDPSSODescriptor();
                    var outboundContext = buildOutboundContext(context, request, relayState);
                    invokeOutboundMessageHandlers(spDescriptor, idpDescriptor, outboundContext.getMessageContext());
                    encoder.setMessageContext(outboundContext.getMessageContext());
                    encoder.initialize();
                    encoder.prepareContext();
                    encoder.encode();
                    storeMessage(context, request);
                    SAML2Utils.logProtocolMessage(request);
                    return;
                } catch (Exception e) {
                    throw new SAMLException("Error encoding SAML message via Jenkins proxy encoder", e);
                }
            }
            super.sendMessage(context, request, relayState);
        }

        private SAML2MessageContext buildOutboundContext(
                SAML2MessageContext context, AuthnRequest request, Object relayState) {
            var acsService = context.getSPAssertionConsumerService();
            var outbound = new SAML2MessageContext(context.getCallContext());
            outbound.setMessageContext(context.getMessageContext());
            outbound.getProfileRequestContext()
                    .setProfileId(context.getProfileRequestContext().getProfileId());
            outbound.getProfileRequestContext()
                    .setInboundMessageContext(context.getProfileRequestContext().getInboundMessageContext());
            outbound.getProfileRequestContext()
                    .setOutboundMessageContext(
                            context.getProfileRequestContext().getOutboundMessageContext());
            outbound.getMessageContext().setMessage(request);
            outbound.getSAMLEndpointContext().setEndpoint(acsService);
            outbound.getSAMLPeerEndpointContext().setEndpoint(getEndpoint(outbound));
            outbound.getSAMLPeerEntityContext()
                    .setRole(context.getSAMLPeerEntityContext().getRole());
            outbound.getSAMLPeerEntityContext()
                    .setEntityId(context.getSAMLPeerEntityContext().getEntityId());
            outbound.getSAMLProtocolContext()
                    .setProtocol(context.getSAMLProtocolContext().getProtocol());
            outbound.getSecurityParametersContext()
                    .setSignatureSigningParameters(
                            this.signatureSigningParametersProvider.build(context.getSPSSODescriptor()));
            if (relayState != null) {
                outbound.getSAMLBindingContext().setRelayState(relayState.toString());
            }
            return outbound;
        }
    }

    /**
     * Subclass of {@link Pac4jHTTPPostEncoder} that injects {@code jenkinsRootUrl} into the
     * Velocity context, enabling the {@code saml2-post-binding.vm} override to build an
     * absolute form action URL pointing at {@link SamlIdpProxyAction}.
     */
    static class JenkinsRootUrlPostEncoder extends Pac4jHTTPPostEncoder {

        JenkinsRootUrlPostEncoder(Pac4jSAMLResponse responseAdapter) {
            super(responseAdapter);
            // Use a unique path so this template is not shadowed by the opensaml-saml-impl copy
            // at templates/saml2-post-binding.vm (both are on the same PluginClassLoader).
            setVelocityTemplateId("/jenkins-templates/saml2-post-binding.vm");
        }

        @Override
        protected void populateVelocityContext(
                Context velocityContext, MessageContext messageContext, String endpointURL)
                throws MessageEncodingException {
            super.populateVelocityContext(velocityContext, messageContext, endpointURL);
            Jenkins jenkins = Jenkins.getInstanceOrNull();
            String rootUrl = jenkins != null ? jenkins.getRootUrl() : null;
            if (rootUrl == null) {
                LOGGER.log(Level.WARNING, "Jenkins root URL is not configured; samlIdpProxy/js will not load");
                rootUrl = "/";
            }
            velocityContext.put("jenkinsRootUrl", StringEscapeUtils.escapeHtml4(rootUrl));
        }
    }
}
