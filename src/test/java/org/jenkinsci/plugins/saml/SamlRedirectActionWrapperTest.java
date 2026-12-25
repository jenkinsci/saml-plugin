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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.instanceOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.opensaml.saml.common.xml.SAMLConstants.SAML2_POST_BINDING_URI;

import jakarta.servlet.http.HttpSession;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.commons.io.IOUtils;
import org.htmlunit.WebResponse;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.Issue;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.kohsuke.stapler.HttpResponse;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.StaplerResponse2;
import org.pac4j.core.client.IndirectClient;
import org.pac4j.core.exception.http.ForbiddenAction;
import org.pac4j.core.exception.http.UnauthorizedAction;
import org.pac4j.saml.client.SAML2Client;

@WithJenkins
class SamlRedirectActionWrapperTest {

    private static String loadPostMetadata() throws Exception {
        String base = IOUtils.toString(
                Objects.requireNonNull(SamlRedirectActionWrapperTest.class
                        .getClassLoader()
                        .getResourceAsStream(
                                "org/jenkinsci/plugins/saml/OpenSamlWrapperTest/metadataWrapper/metadata.xml")),
                StandardCharsets.UTF_8);
        return base.replace(
                "Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"http://192.168.99.100:8080/simplesaml/saml2/idp/SSOService.php\"",
                "Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"http://192.168.99.100:8080/simplesaml/saml2/idp/SSOService.php\"");
    }

    private static SamlSecurityRealm configurePostRealm(JenkinsRule r) throws Exception {
        SamlSecurityRealm realm = new SamlSecurityRealm(
                new IdpMetadataConfiguration(loadPostMetadata()),
                "displayName",
                "groups",
                86400,
                "uid",
                "email",
                null,
                null,
                null,
                "none",
                SAML2_POST_BINDING_URI,
                Collections.emptyList());
        r.jenkins.setSecurityRealm(realm);
        return realm;
    }

    @Issue("https://github.com/jenkinsci/saml-plugin/issues/780")
    @Test
    void ajaxCommenceLoginReturns401InsteadOf500(JenkinsRule r) throws Exception {
        configurePostRealm(r);

        JenkinsRule.WebClient wc = r.createWebClient();
        wc.getOptions().setThrowExceptionOnFailingStatusCode(false);
        wc.addRequestHeader("X-Requested-With", "XMLHttpRequest");

        WebResponse resp =
                wc.getPage(new URL(r.getURL(), "securityRealm/commenceLogin")).getWebResponse();

        assertEquals(401, resp.getStatusCode());
    }

    @Issue("https://github.com/jenkinsci/saml-plugin/issues/780")
    @Test
    void staleAttemptedAuthenticationInvalidatesSessionAndReturnsPostForm(JenkinsRule r) throws Exception {
        SamlSecurityRealm realm = configurePostRealm(r);

        StaplerRequest2 req = mock(StaplerRequest2.class);
        StaplerResponse2 rsp = mock(StaplerResponse2.class);
        HttpSession staleSession = mock(HttpSession.class);
        HttpSession freshSession = mock(HttpSession.class);
        AtomicBoolean invalidated = new AtomicBoolean(false);

        when(req.getScheme()).thenReturn("http");
        when(req.getServerName()).thenReturn("localhost");
        when(req.getServerPort()).thenReturn(8080);
        when(req.getContextPath()).thenReturn("/jenkins");
        when(req.getRequestURI()).thenReturn("/jenkins/securityRealm/commenceLogin");
        when(req.getRequestURL()).thenReturn(new StringBuffer(r.getURL() + "securityRealm/commenceLogin"));
        when(req.getHeaderNames()).thenReturn(Collections.emptyEnumeration());
        when(req.getParameterNames()).thenReturn(Collections.emptyEnumeration());
        when(req.getSession(false)).thenAnswer(inv -> invalidated.get() ? null : staleSession);
        when(req.getSession(true)).thenAnswer(inv -> invalidated.get() ? freshSession : staleSession);
        when(req.getSession()).thenAnswer(inv -> invalidated.get() ? freshSession : staleSession);

        when(staleSession.getAttribute("JenkinsSAML2Client" + IndirectClient.ATTEMPTED_AUTHENTICATION_SUFFIX))
                .thenReturn("true");
        doAnswer(inv -> {
                    invalidated.set(true);
                    return null;
                })
                .when(staleSession)
                .invalidate();

        StringWriter writer = new StringWriter();
        when(rsp.getWriter()).thenReturn(new PrintWriter(writer));

        HttpResponse response = realm.doCommenceLogin(req, rsp);

        assertTrue(invalidated.get(), "Expected stale session with attemptedAuthentication to be invalidated");
        verify(rsp, never()).setStatus(401);

        response.generateResponse(req, rsp, null);
        String html = writer.toString();
        assertThat(html, containsString("name=\"SAMLRequest\""));
    }

    @Issue("https://github.com/jenkinsci/saml-plugin/issues/780")
    @Test
    void wrapperCapturesUnauthorizedAndForbiddenHttpActionsWithoutIllegalState(JenkinsRule r) throws Exception {
        SamlSecurityRealm realm = configurePostRealm(r);
        StaplerRequest2 req = mock(StaplerRequest2.class);
        StaplerResponse2 rsp = mock(StaplerResponse2.class);
        HttpSession session = mock(HttpSession.class);
        when(req.getHeaderNames()).thenReturn(Collections.emptyEnumeration());
        when(req.getParameterNames()).thenReturn(Collections.emptyEnumeration());
        when(req.getSession(false)).thenReturn(session);

        SAML2Client unauthorizedClient = mock(SAML2Client.class);
        when(unauthorizedClient.getName()).thenReturn("JenkinsSAML2Client");
        when(unauthorizedClient.getRedirectionAction(any())).thenThrow(new UnauthorizedAction());

        SamlRedirectActionWrapper unauthorizedWrapper =
                new SamlRedirectActionWrapper(realm.getSamlPluginConfig(), req, rsp) {
                    @Override
                    protected SAML2Client createSAML2Client() {
                        return unauthorizedClient;
                    }
                };
        assertNull(unauthorizedWrapper.get());
        assertThat(unauthorizedWrapper.getHttpAction(), instanceOf(UnauthorizedAction.class));
        assertEquals(401, unauthorizedWrapper.getHttpAction().getCode());
        verify(unauthorizedClient, times(2)).getRedirectionAction(any());
        verify(session, times(1)).invalidate();

        SAML2Client forbiddenClient = mock(SAML2Client.class);
        when(forbiddenClient.getName()).thenReturn("JenkinsSAML2Client");
        when(forbiddenClient.getRedirectionAction(any())).thenThrow(new ForbiddenAction());

        SamlRedirectActionWrapper forbiddenWrapper =
                new SamlRedirectActionWrapper(realm.getSamlPluginConfig(), req, rsp) {
                    @Override
                    protected SAML2Client createSAML2Client() {
                        return forbiddenClient;
                    }
                };
        assertNull(forbiddenWrapper.get());
        assertThat(forbiddenWrapper.getHttpAction(), instanceOf(ForbiddenAction.class));
        assertEquals(403, forbiddenWrapper.getHttpAction().getCode());
        verify(forbiddenClient, times(1)).getRedirectionAction(any());
    }
}
