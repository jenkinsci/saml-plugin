/* Licensed to Jenkins CI under one or more contributor license
agreements.  See the NOTICE file distributed with this work
for additional information regarding copyright ownership.
Jenkins CI licenses this file to you under the Apache License,
Version 2.0 (the "License"); you may not use this file except
in compliance with the License.  You may obtain a copy of the
License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License. */

package org.jenkinsci.plugins.saml;

import hudson.Extension;
import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import jenkins.model.Jenkins;
import jenkins.security.csp.Contributor;
import jenkins.security.csp.CspBuilder;
import jenkins.security.csp.Directive;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.Beta;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

/**
 * Adds the configured SAML IdP's origin to the {@code form-action} CSP directive.
 *
 * <p>SAML HTTP-POST binding sends the {@code AuthnRequest} as a self-submitting HTML
 * form whose {@code action} points to the IdP's SSO endpoint (e.g.
 * {@code https://keycloak.example.com/realms/cbci/protocol/saml}). Jenkins' default
 * {@code form-action 'self'} blocks cross-origin form submissions, preventing login.
 *
 * <p>This contributor reads the IdP origin from the configured {@link IdpMetadataConfiguration}
 * and adds it to {@code form-action} so that the SAML POST can reach the IdP directly.
 */
@Extension
@Restricted(Beta.class)
public class SamlIdpCspContributor implements Contributor {

    private static final Logger LOGGER = Logger.getLogger(SamlIdpCspContributor.class.getName());

    @Override
    public void apply(CspBuilder cspBuilder) {
        Jenkins jenkins = Jenkins.getInstanceOrNull();
        if (jenkins == null) {
            return;
        }
        if (!(jenkins.getSecurityRealm() instanceof SamlSecurityRealm samlRealm)) {
            return;
        }
        if (!SAMLConstants.SAML2_POST_BINDING_URI.equals(samlRealm.getBinding())) {
            return;
        }
        IdpMetadataConfiguration idpConfig = samlRealm.getIdpMetadataConfiguration();
        if (idpConfig == null) {
            return;
        }

        String origin = resolveIdpOrigin(idpConfig);
        if (origin != null) {
            LOGGER.fine(() -> "SamlIdpCspContributor: adding " + origin + " to form-action");
            cspBuilder.add(Directive.FORM_ACTION, origin);
        }
    }

    private static String resolveIdpOrigin(IdpMetadataConfiguration idpConfig) {
        // Prefer SSO endpoint origins from cached metadata XML.
        try {
            String xml = idpConfig.getIdpMetadata();
            if (xml != null && !xml.isBlank()) {
                String origin = firstSsoOriginFromXml(xml);
                if (origin != null) {
                    return origin;
                }
            }
        } catch (IOException e) {
            LOGGER.log(Level.FINE, "Could not read IdP metadata XML; falling back to metadata URL origin", e);
        }

        // Fall back to the metadata fetch URL origin.
        String metadataUrl = idpConfig.getUrl();
        if (metadataUrl != null && !metadataUrl.isBlank()) {
            return originOf(metadataUrl);
        }
        return null;
    }

    private static String firstSsoOriginFromXml(String xml) {
        try {
            var dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            var doc = dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
            NodeList ssoServices =
                    doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:metadata", "SingleSignOnService");
            for (int i = 0; i < ssoServices.getLength(); i++) {
                var locationAttr = ssoServices.item(i).getAttributes().getNamedItem("Location");
                if (locationAttr != null) {
                    String origin = originOf(locationAttr.getNodeValue());
                    if (origin != null) {
                        return origin;
                    }
                }
            }
        } catch (ParserConfigurationException | SAXException | IOException e) {
            LOGGER.log(Level.WARNING, "Could not parse IdP metadata XML for CSP form-action", e);
        }
        return null;
    }

    private static String originOf(String url) {
        try {
            URI uri = new URI(url);
            String scheme = uri.getScheme();
            if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
                LOGGER.log(Level.WARNING, "Refusing non-HTTP/HTTPS IdP URL for CSP origin: " + url);
                return null;
            }
            int port = uri.getPort();
            return scheme + "://" + uri.getHost() + (port != -1 ? ":" + port : "");
        } catch (URISyntaxException e) {
            LOGGER.log(Level.WARNING, "Could not parse IdP URL for CSP origin: " + url, e);
            return null;
        }
    }
}
