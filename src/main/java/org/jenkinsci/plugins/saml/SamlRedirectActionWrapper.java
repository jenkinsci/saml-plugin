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

import jakarta.servlet.http.HttpSession;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.StaplerResponse2;
import org.pac4j.core.client.IndirectClient;
import org.pac4j.core.context.CallContext;
import org.pac4j.core.context.WebContext;
import org.pac4j.core.context.session.SessionStore;
import org.pac4j.core.exception.http.HttpAction;
import org.pac4j.core.exception.http.RedirectionAction;
import org.pac4j.core.exception.http.UnauthorizedAction;
import org.pac4j.core.http.ajax.AjaxRequestResolver;
import org.pac4j.saml.client.SAML2Client;

/**
 * Process the current configuration and request to prepare a Redirection to the IdP.
 */
public class SamlRedirectActionWrapper extends OpenSAMLWrapper<RedirectionAction> {
    private static final Logger LOG = Logger.getLogger(SamlRedirectActionWrapper.class.getName());

    private HttpAction httpAction;

    public SamlRedirectActionWrapper(
            SamlPluginConfig samlPluginConfig, StaplerRequest2 request, StaplerResponse2 response) {
        this.request = request;
        this.response = response;
        this.samlPluginConfig = samlPluginConfig;
    }

    /**
     * @return the HTTP action returned when redirection could not be built, or {@code null} on redirect.
     */
    public HttpAction getHttpAction() {
        return httpAction;
    }

    /**
     * @return the redirection URL to the IdP, or {@code null} when an {@link HttpAction} was produced instead.
     * @throws IllegalStateException if something goes wrong.
     */
    @Override
    protected RedirectionAction process() throws IllegalStateException {
        SAML2Client client = createSAML2Client();
        this.httpAction = null;
        CallContext ctx = new CallContext(createWebContext(), createSessionStore());
        try {
            if (!isAjaxRequest(client, ctx)
                    && hasAttemptedAuthentication(client, ctx.webContext(), ctx.sessionStore())
                    && invalidateExistingSession()) {
                ctx = new CallContext(createWebContext(), createSessionStore());
            }
            return client.getRedirectionAction(ctx).orElse(null);
        } catch (HttpAction e) {
            if (!isAjaxRequest(client, ctx) && e instanceof UnauthorizedAction && invalidateExistingSession()) {
                try {
                    CallContext retryCtx = new CallContext(createWebContext(), createSessionStore());
                    return client.getRedirectionAction(retryCtx).orElse(null);
                } catch (HttpAction retryAction) {
                    if (retryAction instanceof RedirectionAction redirectionAction) {
                        return redirectionAction;
                    }
                    LOG.log(
                            Level.FINE,
                            "SAML redirection returned HTTP action {0} after session invalidation",
                            retryAction.getCode());
                    this.httpAction = retryAction;
                    return null;
                }
            }
            if (e instanceof RedirectionAction redirectionAction) {
                return redirectionAction;
            }
            LOG.log(Level.FINE, "SAML redirection returned HTTP action {0}", e.getCode());
            this.httpAction = e;
            return null;
        }
    }

    private static boolean isAjaxRequest(SAML2Client client, CallContext ctx) {
        AjaxRequestResolver resolver = client.getAjaxRequestResolver();
        return resolver != null && resolver.isAjax(ctx);
    }

    private static boolean hasAttemptedAuthentication(
            SAML2Client client, WebContext context, SessionStore sessionStore) {
        if (sessionStore == null) {
            return false;
        }
        return sessionStore
                .get(context, client.getName() + IndirectClient.ATTEMPTED_AUTHENTICATION_SUFFIX)
                .filter(value -> !"".equals(value))
                .isPresent();
    }

    private boolean invalidateExistingSession() {
        if (request == null) {
            return false;
        }
        HttpSession session = request.getSession(false);
        if (session == null) {
            return false;
        }
        try {
            session.invalidate();
        } catch (IllegalStateException ignored) {
            // Ignore if the session was already invalidated concurrently.
        }
        return true;
    }
}
