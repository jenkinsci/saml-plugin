/*
 * Copyright 2021 CloudBees, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.jenkinsci.plugins.saml;

import static org.hamcrest.CoreMatchers.allOf;
import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.endsWith;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.junit.Assume.assumeTrue;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Playwright;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.util.Secret;
import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.logging.Level;
import jenkins.model.Jenkins;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.htmlunit.Page;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.html.HtmlPasswordInput;
import org.htmlunit.html.HtmlTextInput;
import org.jetbrains.annotations.NotNull;
import org.junit.After;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.RealJenkinsRule;
import org.jvnet.hudson.test.TestExtension;
import org.pac4j.saml.client.SAML2Client;
import org.pac4j.saml.config.SAML2Configuration;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.MountableFile;

public class LiveTest {

    @BeforeClass
    public static void requiresDocker() {
        assumeTrue(DockerClientFactory.instance().isDockerAvailable());
    }

    @Rule
    public final RealJenkinsRule rr = new RealJenkinsRule();

    @SuppressWarnings("rawtypes")
    private final GenericContainer samlContainer =
            new GenericContainer("kristophjunge/test-saml-idp:1.14.15").withExposedPorts(80);

    @After
    public void stop() {
        samlContainer.stop();
    }

    private static final String SAML2_REDIRECT_BINDING_URI = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    private static final String SAML2_POST_BINDING_URI = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    private static final String SERVICE_PROVIDER_ID = "jenkins-dev";

    @Test
    public void authenticationOK() throws Throwable {
        then(() -> new AuthenticationOK(readIdPMetadataFromURL()));
    }

    private static class AuthenticationOK implements RealJenkinsRule.Step {
        private final String idpMetadata;

        AuthenticationOK(String idpMetadata) {
            this.idpMetadata = idpMetadata;
        }

        @Override
        public void run(JenkinsRule r) throws Throwable {
            SamlSecurityRealm realm = configureBasicSettings(
                    new IdpMetadataConfiguration(idpMetadata),
                    new SamlAdvancedConfiguration(false, null, SERVICE_PROVIDER_ID, null),
                    SAML2_REDIRECT_BINDING_URI);
            r.jenkins.setSecurityRealm(realm);
            configureAuthorization();
            makeLoginWithUser1(r);
        }
    }

    @Test
    public void authenticationRelayState() throws Throwable {
        rr.withLogger("org.jenkinsci.plugins.saml.RefererStateGenerator", Level.FINE);
        then(() -> new AuthenticationRelayStateRandom(readIdPMetadataFromURL()));
    }

    private static class AuthenticationRelayStateRandom implements RealJenkinsRule.Step {
        private final String idpMetadata;

        AuthenticationRelayStateRandom(String idpMetadata) {
            this.idpMetadata = idpMetadata;
        }

        @Override
        public void run(JenkinsRule r) throws Throwable {
            IdpMetadataConfiguration idpMetadataConfiguration = new IdpMetadataConfiguration(idpMetadata);
            SamlAdvancedConfiguration advancedConfiguration =
                    new SamlAdvancedConfiguration(false, null, SERVICE_PROVIDER_ID, null);
            SamlSecurityRealm realm =
                    configureBasicSettings(idpMetadataConfiguration, advancedConfiguration, SAML2_REDIRECT_BINDING_URI);
            r.jenkins.setSecurityRealm(realm);
            configureAuthorization();
            final HtmlPage htmlPage = makeLoginWithUser1(r, "/builds");
            assertThat(htmlPage.getUrl().toString(), endsWith("/builds"));
            Jenkins.logRecords.stream()
                    .filter(l -> l.getLoggerName().equals("org.jenkinsci.plugins.saml.RefererStateGenerator"))
                    .forEach(l -> assertThat(l.getMessage(), containsString("Safe URL redirection: /builds")));
        }
    }

    @Test
    public void authenticationOKFromURL() throws Throwable {
        then(() -> new AuthenticationOKFromURL(createIdPMetadataURL()));
    }

    private static class AuthenticationOKFromURL implements RealJenkinsRule.Step {
        private final String idpMetadataUrl;

        AuthenticationOKFromURL(String idpMetadataUrl) {
            this.idpMetadataUrl = idpMetadataUrl;
        }

        @Override
        public void run(JenkinsRule r) throws Throwable {
            SamlSecurityRealm realm = configureBasicSettings(
                    new IdpMetadataConfiguration(idpMetadataUrl, 0L),
                    new SamlAdvancedConfiguration(false, null, SERVICE_PROVIDER_ID, null),
                    SAML2_REDIRECT_BINDING_URI);
            Jenkins.XSTREAM2.toXMLUTF8(realm, System.out);
            System.out.println();
            r.jenkins.setSecurityRealm(realm);
            configureAuthorization();
            makeLoginWithUser1(r);
        }
    }

    @Test
    public void authenticationOKPostBinding() throws Throwable {
        then(() -> new AuthenticationOKPostBinding(readIdPMetadataFromURL()));
    }

    private static class AuthenticationOKPostBinding implements RealJenkinsRule.Step {
        private final String idpMetadata;

        AuthenticationOKPostBinding(String idpMetadata) {
            this.idpMetadata = idpMetadata;
        }

        @Override
        public void run(JenkinsRule r) throws Throwable {
            SamlSecurityRealm realm = configureBasicSettings(
                    new IdpMetadataConfiguration(idpMetadata),
                    new SamlAdvancedConfiguration(false, null, SERVICE_PROVIDER_ID, null),
                    SAML2_POST_BINDING_URI);
            r.jenkins.setSecurityRealm(realm);
            configureAuthorization();
            makeLoginWithUser1(r);
        }
    }

    /**
     * Verifies that with HTTP-POST binding and CSP enforcement enabled:
     * <ul>
     *   <li>The authn-request form has no inline {@code onload} handler (no {@code script-src-attr} violation)</li>
     *   <li>The form loads the auto-submit script from {@code samlIdpProxy/js} (unprotected endpoint)</li>
     *   <li>The {@code Content-Security-Policy} header includes the IdP origin in {@code form-action}
     *       (no {@code form-action} violation when the form posts to the IdP)</li>
     *   <li>End-to-end login still succeeds under CSP</li>
     * </ul>
     */
    @Test
    public void postBindingCspCompliant() throws Throwable {
        // idpOrigin is computed inside the lambda (after startSimpleSAML has bound the port)
        // but in the outer JVM — the container is not accessible from the forked runRemotely JVM.
        then(() -> new PostBindingCspCompliant(
                readIdPMetadataFromURL(),
                "http://" + samlContainer.getHost() + ":" + samlContainer.getFirstMappedPort()));
    }

    private static class PostBindingCspCompliant implements RealJenkinsRule.Step {
        private final String idpMetadata;
        private final String idpOrigin;

        PostBindingCspCompliant(String idpMetadata, String idpOrigin) {
            this.idpMetadata = idpMetadata;
            this.idpOrigin = idpOrigin;
        }

        @Override
        public void run(JenkinsRule r) throws Throwable {
            SamlSecurityRealm realm = configureBasicSettings(
                    new IdpMetadataConfiguration(idpMetadata),
                    new SamlAdvancedConfiguration(false, null, SERVICE_PROVIDER_ID, null),
                    SAML2_POST_BINDING_URI);
            r.jenkins.setSecurityRealm(realm);
            configureAuthorization();

            // Enable CSP enforcement so the header is emitted on every response.
            jenkins.security.csp.impl.CspConfiguration.all()
                    .get(jenkins.security.csp.impl.CspConfiguration.class)
                    .setEnforce(true);

            // Fetch the authn-request form page with JS disabled so HtmlUnit does not
            // attempt to execute the external auto-submit script (SimpleSAML is unreachable
            // from inside runRemotely; we only need to inspect the page).
            JenkinsRule.WebClient wc = r.createWebClient();
            wc.setJavaScriptEnabled(false);
            wc.setThrowExceptionOnFailingStatusCode(false);

            // commenceLogin returns the POST binding form page directly (200, not a redirect).
            org.htmlunit.WebResponse formResponse =
                    wc.getPage(r.getURL() + "securityRealm/commenceLogin").getWebResponse();

            assertThat(formResponse.getStatusCode(), is(200));
            String html = formResponse.getContentAsString();

            // 1. No inline onload handler — no script-src-attr violation.
            assertThat(
                    "Form page must not contain inline onload handler",
                    html,
                    org.hamcrest.Matchers.not(containsString("onload")));

            // 2. External auto-submit script from the unprotected samlIdpProxy/js endpoint.
            assertThat(
                    "Form page must reference samlIdpProxy/js for auto-submit",
                    html,
                    containsString("samlIdpProxy/js"));

            // 3. CSP header includes the IdP origin in form-action.
            String csp = formResponse.getResponseHeaderValue("Content-Security-Policy");
            assertThat(
                    "CSP header must be present with enforcement enabled", csp, org.hamcrest.Matchers.notNullValue());
            assertThat(
                    "form-action in CSP must include the IdP origin so the POST can reach the IdP",
                    csp,
                    containsString(idpOrigin));

            // 4. Full login succeeds end-to-end under CSP enforcement.
            makeLoginWithUser1(r);
        }
    }

    /**
     * True end-to-end CSP test using a real Chromium browser (via Playwright).
     *
     * <p>Chromium enforces CSP headers natively. This test proves that with CSP enforcement
     * active, a real browser can complete a SAML HTTP-POST binding login without any CSP
     * violations blocking the flow. If {@code script-src-attr} or {@code form-action} are
     * violated, Chromium blocks the submission and the login never reaches SimpleSAML —
     * the test will time out waiting for the IdP login page.
     */
    @Test
    public void postBindingCspCompliantChromium() throws Throwable {
        rr.startJenkins();
        try {
            startSimpleSAML(rr.getUrl().toString());
            String idpMetadata = readIdPMetadataFromURL();

            // Configure Jenkins: SAML realm + POST binding + CSP enforcement. Done remotely.
            rr.runRemotely(new SetupPostBindingWithCsp(idpMetadata));

            String jenkinsUrl = rr.getUrl().toString();

            // Drive the browser from the outer JVM — Playwright cannot be serialized into
            // the forked RealJenkinsRule JVM.
            try (Playwright playwright = Playwright.create();
                    Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true));
                    BrowserContext context = browser.newContext()) {

                com.microsoft.playwright.Page page = context.newPage();
                List<String> cspViolations = new ArrayList<>();
                page.onConsoleMessage(msg -> {
                    if (msg.type().equals("error") && msg.text().contains("Content Security Policy")) {
                        cspViolations.add(msg.text());
                    }
                });
                // Navigate to Jenkins. Jenkins redirects to commenceLogin which serves the SAML
                // POST form. The form's external JS (samlIdpProxy/js) auto-submits it to the IdP.
                // Any CSP violation (script-src-attr or form-action) silently stops this chain —
                // Chromium never reaches SimpleSAML.
                // navigate() uses the "load" wait condition and returns once the IdP login page
                // Navigate to Jenkins inside waitForNavigation so Playwright keeps watching
                // across multiple navigations: 403 → commenceLogin → (JS submit) → SimpleSAML.
                // The JS auto-submit fires after load, triggering another navigation that
                // waitForNavigation (with predicate) catches. Any CSP violation stops the chain
                // silently, the predicate never matches, and the test times out.
                try {
                    page.waitForNavigation(
                            new com.microsoft.playwright.Page.WaitForNavigationOptions()
                                    .setUrl(url -> url.contains("simplesaml"))
                                    .setTimeout(30_000),
                            () -> page.navigate(jenkinsUrl));
                } catch (com.microsoft.playwright.TimeoutError e) {
                    // Check CSP violations first — a non-empty list explains why the navigation
                    // never reached SimpleSAML, giving a clear failure message instead of a timeout.
                    assertThat("No CSP violations must occur during SAML POST binding login", cspViolations, empty());
                    throw e;
                }

                // Assert no CSP violations fired — proves neither script-src-attr nor form-action blocked the flow.
                assertThat("No CSP violations must occur during SAML POST binding login", cspViolations, empty());

                // Assert Chromium reached the IdP — proves no CSP violation blocked the form.
                assertThat(
                        "Chromium must reach the IdP login page — a CSP violation would stop the chain",
                        page.url(),
                        containsString("simplesaml"));

                // Log in and verify the full SAML round-trip back to Jenkins.
                page.locator("#username").fill("user1");
                page.locator("#password").fill("user1pass");
                // SimpleSAML renders a plain <button> as the first button on the login form.
                page.waitForNavigation(
                        new com.microsoft.playwright.Page.WaitForNavigationOptions()
                                .setUrl(url -> url.startsWith(jenkinsUrl))
                                .setTimeout(30_000),
                        () -> page.locator("button").first().click());
                assertThat(page.content(), containsString("Manage Jenkins"));
            }
        } finally {
            rr.stopJenkins();
        }
    }

    private static class SetupPostBindingWithCsp implements RealJenkinsRule.Step {
        private final String idpMetadata;

        SetupPostBindingWithCsp(String idpMetadata) {
            this.idpMetadata = idpMetadata;
        }

        @Override
        public void run(JenkinsRule r) throws Throwable {
            SamlSecurityRealm realm = configureBasicSettings(
                    new IdpMetadataConfiguration(idpMetadata),
                    new SamlAdvancedConfiguration(false, null, SERVICE_PROVIDER_ID, null),
                    SAML2_POST_BINDING_URI);
            r.jenkins.setSecurityRealm(realm);
            configureAuthorization();
            jenkins.security.csp.impl.CspConfiguration.all()
                    .get(jenkins.security.csp.impl.CspConfiguration.class)
                    .setEnforce(true);
        }
    }

    @Test
    public void authenticationFail() throws Throwable {
        then(() -> new AuthenticationFail(readIdPMetadataFromURL()));
    }

    private static class AuthenticationFail implements RealJenkinsRule.Step {
        private final String idpMetadata;

        AuthenticationFail(String idpMetadata) {
            this.idpMetadata = idpMetadata;
        }

        @Override
        public void run(JenkinsRule r) throws Throwable {
            SamlSecurityRealm realm = configureBasicSettings(
                    new IdpMetadataConfiguration(idpMetadata),
                    new SamlAdvancedConfiguration(false, null, SERVICE_PROVIDER_ID, null),
                    SAML2_REDIRECT_BINDING_URI);
            r.jenkins.setSecurityRealm(realm);
            configureAuthorization();
            JenkinsRule.WebClient wc = r.createWebClient();
            HtmlPage login = openLogin(wc, r);
            ((HtmlTextInput) login.getElementById("username")).setText("user1");
            ((HtmlPasswordInput) login.getElementById("password")).setText("WrOnGpAsSwOrD");
            HtmlPage fail = login.getElementsByTagName("button").get(0).click();
            assertThat(
                    fail.getWebResponse().getContentAsString(),
                    containsString(
                            "Either no user with the given username could be found, or the password you gave was wrong"));
            assertThat(fail.getUrl().toString(), containsString("simplesaml/module.php/core/loginuserpass.php"));
        }
    }

    @Test
    public void withProperty() throws Throwable {
        then(() -> new AuthenticationWithProperty(readIdPMetadataFromURL()));
    }

    private record AuthenticationWithProperty(String idpMetadata) implements RealJenkinsRule.Step {

        @Override
        public void run(JenkinsRule r) throws Throwable {
            SamlSecurityRealm realm = configureBasicSettings(
                    new IdpMetadataConfiguration(idpMetadata),
                    new SamlAdvancedConfiguration(false, null, SERVICE_PROVIDER_ID, null),
                    SAML2_REDIRECT_BINDING_URI);
            realm.getProperties().add(new SamlPropertyTestImpl());
            r.jenkins.setSecurityRealm(realm);
            configureAuthorization();
            makeLoginWithUser1(r);
            assertThat(SamlPropertyTestImpl.ExecutionImpl.calledConfiguration, is(true));
            assertThat(SamlPropertyTestImpl.ExecutionImpl.calledClient, is(true));
        }
    }

    public static class SamlPropertyTestImpl extends SamlProperty {
        @NonNull
        @Override
        public SamlPropertyExecution newExecution() {
            return new ExecutionImpl();
        }

        private static class ExecutionImpl implements SamlPropertyExecution {
            private static boolean calledConfiguration = false;
            private static boolean calledClient = false;

            @Override
            public void customizeConfiguration(@NotNull SAML2Configuration configuration) {
                calledConfiguration = true;
            }

            @Override
            public void customizeClient(@NotNull SAML2Client client) {
                calledClient = true;
            }
        }

        @TestExtension
        public static class DescriptorImpl extends SamlPropertyDescriptor {}
    }

    private String readIdPMetadataFromURL() throws IOException {
        // get saml metadata from IdP
        URL metadata = new URL(createIdPMetadataURL());
        URLConnection connection = metadata.openConnection();
        return IOUtils.toString(connection.getInputStream(), StandardCharsets.UTF_8);
    }

    private String createIdPMetadataURL() {
        return "http://" + samlContainer.getHost() + ":" + samlContainer.getFirstMappedPort()
                + "/simplesaml/saml2/idp/metadata.php";
    }

    @FunctionalInterface
    private interface SupplierWithIO<T> {
        T get() throws IOException;
    }

    private void then(SupplierWithIO<RealJenkinsRule.Step> provider) throws Throwable {
        rr.startJenkins();
        try {
            startSimpleSAML(rr.getUrl().toString());
            rr.runRemotely(provider.get());
        } finally {
            rr.stopJenkins();
        }
    }

    private static void configureAuthorization() {
        Jenkins.get()
                .setAuthorizationStrategy(new MockAuthorizationStrategy()
                        .grant(Jenkins.ADMINISTER)
                        .everywhere()
                        .to("group1")
                        .grant(Jenkins.READ)
                        .everywhere()
                        .to("group2"));
    }

    private static SamlSecurityRealm configureBasicSettings(
            IdpMetadataConfiguration idpMetadataConfiguration,
            SamlAdvancedConfiguration advancedConfiguration,
            String binding)
            throws IOException {
        // TODO use @DataBoundSetter wherever possible and load defaults from DescriptorImpl
        File samlKey = new File(Jenkins.get().getRootDir(), "saml-key.jks");
        FileUtils.copyURLToFile(Objects.requireNonNull(LiveTest.class.getResource("LiveTest/saml-key.jks")), samlKey);
        SamlEncryptionData samlEncryptionData = new SamlEncryptionData(
                samlKey.getAbsolutePath(),
                Secret.fromString("changeit"),
                Secret.fromString("changeit"),
                null,
                false,
                true);
        return new SamlSecurityRealm(
                idpMetadataConfiguration,
                "displayName",
                "eduPersonAffiliation",
                86400,
                "uid",
                "email",
                null,
                advancedConfiguration,
                samlEncryptionData,
                "none",
                binding,
                Collections.emptyList());
    }

    private void startSimpleSAML(String rootUrl) {
        samlContainer
                .withEnv("SIMPLESAMLPHP_SP_ENTITY_ID", SERVICE_PROVIDER_ID)
                .withEnv("SIMPLESAMLPHP_SP_ASSERTION_CONSUMER_SERVICE", rootUrl + "securityRealm/finishLogin")
                . // login back URL
                withEnv("SIMPLESAMLPHP_SP_SINGLE_LOGOUT_SERVICE", rootUrl + "logout"); // unused
        System.out.println(samlContainer.getEnv());
        samlContainer.start();
        samlContainer.copyFileToContainer(
                MountableFile.forClasspathResource("org/jenkinsci/plugins/saml/LiveTest/users.php"),
                "/var/www/simplesamlphp/config/authsources.php"); // users info
        samlContainer.copyFileToContainer(
                MountableFile.forClasspathResource("org/jenkinsci/plugins/saml/LiveTest/config.php"),
                "/var/www/simplesamlphp/config/config.php"); // config info,
        samlContainer.copyFileToContainer(
                MountableFile.forClasspathResource("org/jenkinsci/plugins/saml/LiveTest/saml20-idp-hosted.php"),
                "/var/www/simplesamlphp/metadata/saml20-idp-hosted.php"); // IdP advanced configuration
    }

    private static HtmlPage openLogin(JenkinsRule.WebClient wc, JenkinsRule r) throws Exception {
        return openLogin(wc, r, null);
    }

    private static HtmlPage openLogin(JenkinsRule.WebClient wc, JenkinsRule r, String startUrl) throws Exception {
        wc.setThrowExceptionOnFailingStatusCode(false);
        String loc = r.getURL().toString();
        if (startUrl != null) {
            loc += startUrl;
        }
        // in default redirectEnabled mode, this gets a 403 from Jenkins, perhaps because the redirect to
        // /securityRealm/commenceLogin is via JavaScript not a 302
        while (true) {
            @SuppressWarnings("deprecation")
            Page p = wc.getPage(loc);
            int code = p.getWebResponse().getStatusCode();
            switch (code) {
                case 302:
                case 303:
                    loc = p.getWebResponse().getResponseHeaderValue("Location");
                    System.out.println("redirecting to " + loc);
                    break;
                case 200:
                    wc.setRedirectEnabled(true);
                    wc.setThrowExceptionOnFailingStatusCode(true);
                    assertThat(
                            p.getWebResponse().getContentAsString(),
                            containsString("Enter your username and password")); // SAML service login page
                    return (HtmlPage) p;
                default:
                    assert false : code;
            }
        }
    }

    private static void makeLoginWithUser1(JenkinsRule r) throws Exception {
        makeLoginWithUser1(r, null);
    }

    private static HtmlPage makeLoginWithUser1(JenkinsRule r, String from) throws Exception {
        JenkinsRule.WebClient wc = r.createWebClient();
        HtmlPage login = openLogin(wc, r, from);
        ((HtmlTextInput) login.getElementById("username")).setText("user1");
        ((HtmlPasswordInput) login.getElementById("password")).setText("user1pass");
        HtmlPage dashboard = login.getElementsByTagName("button").get(0).click();
        assertThat(
                dashboard.getWebResponse().getContentAsString(),
                allOf(containsString("User 1"), containsString("Manage Jenkins")));
        return dashboard;
    }
}
