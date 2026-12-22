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
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.core.IsIterableContaining.hasItem;
import static org.hamcrest.core.StringContains.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.opensaml.saml.common.xml.SAMLConstants.SAML2_POST_BINDING_URI;
import static org.opensaml.saml.common.xml.SAMLConstants.SAML2_REDIRECT_BINDING_URI;

import hudson.XmlFile;
import hudson.model.User;
import hudson.security.ACL;
import hudson.security.AuthorizationStrategy;
import hudson.security.GroupDetails;
import hudson.security.SecurityRealm;
import hudson.security.UserMayOrMayNotExistException2;
import hudson.util.Secret;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.LogManager;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import jenkins.model.IdStrategy;
import jenkins.security.LastGrantedAuthoritiesProperty;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.apache.commons.lang3.StringUtils;
import org.hamcrest.Description;
import org.hamcrest.TypeSafeMatcher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.Issue;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.LogRecorder;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.jvnet.hudson.test.recipes.LocalData;
import org.jvnet.hudson.test.recipes.WithTimeout;
import org.pac4j.saml.profile.SAML2Profile;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * Different configurations tests
 */
@WithJenkins
class SamlSecurityRealmTest {

    private JenkinsRule jenkinsRule;

    public final LogRecorder logs = new LogRecorder().record(SamlSecurityRealm.class, Level.WARNING);

    private SamlSecurityRealm samlSecurityRealm;

    @BeforeEach
    void start(JenkinsRule jenkinsRule) {
        this.jenkinsRule = jenkinsRule;
        SecurityRealm securityRealm = jenkinsRule.getInstance().getSecurityRealm();
        assertThat("The security realm should be saml", securityRealm, instanceOf(SamlSecurityRealm.class));
        samlSecurityRealm = (SamlSecurityRealm) securityRealm;
        Logger logger = Logger.getLogger("org.jenkinsci.plugins.saml");
        logger.setLevel(Level.FINEST);
        LogManager.getLogManager().addLogger(logger);
        Logger logger1 = Logger.getLogger("org.pac4j");
        logger1.setLevel(Level.FINEST);
        LogManager.getLogManager().addLogger(logger1);
    }

    @SuppressWarnings("deprecation")
    @LocalData
    @Test
    void testReadSimpleConfiguration() throws IOException {
        assertEquals("urn:mace:dir:attribute-def:displayName", samlSecurityRealm.getDisplayNameAttributeName());
        assertEquals("urn:mace:dir:attribute-def:groups", samlSecurityRealm.getGroupsAttributeName());
        assertEquals(86400, samlSecurityRealm.getMaximumAuthenticationLifetime().longValue());
        assertEquals("none", samlSecurityRealm.getUsernameCaseConversion());
        assertEquals("urn:mace:dir:attribute-def:mail", samlSecurityRealm.getEmailAttributeName());
        assertEquals("urn:mace:dir:attribute-def:uid", samlSecurityRealm.getUsernameAttributeName());
        assertTrue(
                samlSecurityRealm.getIdpMetadataConfiguration().getIdpMetadata().startsWith("<?xml version"));
        assertEquals(SAML2_REDIRECT_BINDING_URI, samlSecurityRealm.getBinding());
    }

    @SuppressWarnings("deprecation")
    @LocalData
    @Test
    void testReadSimpleConfigurationHTTPPost() throws IOException {
        assertEquals("urn:mace:dir:attribute-def:displayName", samlSecurityRealm.getDisplayNameAttributeName());
        assertEquals("urn:mace:dir:attribute-def:groups", samlSecurityRealm.getGroupsAttributeName());
        assertEquals(86400, samlSecurityRealm.getMaximumAuthenticationLifetime().longValue());
        assertEquals("none", samlSecurityRealm.getUsernameCaseConversion());
        assertEquals("urn:mace:dir:attribute-def:mail", samlSecurityRealm.getEmailAttributeName());
        assertEquals("urn:mace:dir:attribute-def:uid", samlSecurityRealm.getUsernameAttributeName());
        assertTrue(
                samlSecurityRealm.getIdpMetadataConfiguration().getIdpMetadata().startsWith("<?xml version"));
        assertEquals(SAML2_POST_BINDING_URI, samlSecurityRealm.getBinding());
    }

    @SuppressWarnings("deprecation")
    @LocalData
    @Test
    void testReadSimpleConfigurationLowercase() throws Exception {
        assertEquals("urn:mace:dir:attribute-def:displayName", samlSecurityRealm.getDisplayNameAttributeName());
        assertEquals("urn:mace:dir:attribute-def:groups", samlSecurityRealm.getGroupsAttributeName());
        assertEquals(86400, samlSecurityRealm.getMaximumAuthenticationLifetime().longValue());
        assertEquals("lowercase", samlSecurityRealm.getUsernameCaseConversion());
        assertEquals("urn:mace:dir:attribute-def:uid", samlSecurityRealm.getUsernameAttributeName());
        assertTrue(
                samlSecurityRealm.getIdpMetadataConfiguration().getIdpMetadata().startsWith("<?xml version"));
        assertEquals(SAML2_REDIRECT_BINDING_URI, samlSecurityRealm.getBinding());

        // Case normalization is no longer performed; IdStrategy handles matching natively.
        SAML2Profile profile = new SAML2Profile();
        profile.addAttribute(samlSecurityRealm.getUsernameAttributeName(), "JoeBlogs");
        assertEquals("JoeBlogs", samlSecurityRealm.loadUserName(profile));
        assertThat(samlSecurityRealm.getUserIdStrategy(), instanceOf(IdStrategy.CaseInsensitive.class));
        assertThat(samlSecurityRealm.getGroupIdStrategy(), instanceOf(IdStrategy.CaseInsensitive.class));
    }

    @SuppressWarnings("deprecation")
    @LocalData
    @Test
    void testReadSimpleConfigurationUppercase() throws Exception {
        assertEquals("urn:mace:dir:attribute-def:displayName", samlSecurityRealm.getDisplayNameAttributeName());
        assertEquals("urn:mace:dir:attribute-def:groups", samlSecurityRealm.getGroupsAttributeName());
        assertEquals(86400, samlSecurityRealm.getMaximumAuthenticationLifetime().longValue());
        assertEquals("uppercase", samlSecurityRealm.getUsernameCaseConversion());
        assertEquals("urn:mace:dir:attribute-def:uid", samlSecurityRealm.getUsernameAttributeName());
        assertTrue(
                samlSecurityRealm.getIdpMetadataConfiguration().getIdpMetadata().startsWith("<?xml version"));
        assertEquals(SAML2_REDIRECT_BINDING_URI, samlSecurityRealm.getBinding());

        SAML2Profile profile = new SAML2Profile();
        profile.addAttribute(samlSecurityRealm.getUsernameAttributeName(), "JoeBlogs");
        assertEquals("JoeBlogs", samlSecurityRealm.loadUserName(profile));
    }

    @SuppressWarnings("deprecation")
    @Issue("JENKINS-46007")
    @LocalData
    @Test
    void testReadSimpleConfigurationEncryptionData() throws Exception {
        assertEquals("urn:mace:dir:attribute-def:displayName", samlSecurityRealm.getDisplayNameAttributeName());
        assertEquals("urn:mace:dir:attribute-def:groups", samlSecurityRealm.getGroupsAttributeName());
        assertEquals(86400, samlSecurityRealm.getMaximumAuthenticationLifetime().longValue());
        assertEquals("none", samlSecurityRealm.getUsernameCaseConversion());
        assertEquals("urn:mace:dir:attribute-def:uid", samlSecurityRealm.getUsernameAttributeName());
        assertTrue(
                samlSecurityRealm.getIdpMetadataConfiguration().getIdpMetadata().startsWith("<?xml version"));
        assertEquals("/home/jdk/keystore", samlSecurityRealm.getEncryptionData().getKeystorePath());
        assertEquals(
                Secret.fromString("changeitks"),
                samlSecurityRealm.getEncryptionData().getKeystorePassword());
        assertEquals(
                Secret.fromString("changeitpk"),
                samlSecurityRealm.getEncryptionData().getPrivateKeyPassword());
        assertEquals(SAML2_REDIRECT_BINDING_URI, samlSecurityRealm.getBinding());
        jenkinsRule.jenkins.setAuthorizationStrategy(
                AuthorizationStrategy.UNSECURED); // since we cannot actually log in during the test
        jenkinsRule.submit(
                jenkinsRule.createWebClient().goTo("configureSecurity").getFormByName("config"));
        samlSecurityRealm = (SamlSecurityRealm) jenkinsRule.jenkins.getSecurityRealm();
        assertEquals(
                Secret.fromString("changeitks"),
                samlSecurityRealm.getEncryptionData().getKeystorePassword());
        assertEquals(
                Secret.fromString("changeitpk"),
                samlSecurityRealm.getEncryptionData().getPrivateKeyPassword());
        assertThat(
                new XmlFile(new File(jenkinsRule.jenkins.root, "config.xml")).asString(),
                not(containsString("changeit")));
        assertFalse(samlSecurityRealm.getEncryptionData().isForceSignRedirectBindingAuthnRequest());
    }

    @SuppressWarnings("deprecation")
    @LocalData
    @Test
    void testReadSimpleConfigurationAdvancedConfiguration() throws Exception {
        assertEquals("urn:mace:dir:attribute-def:displayName", samlSecurityRealm.getDisplayNameAttributeName());
        assertEquals("urn:mace:dir:attribute-def:groups", samlSecurityRealm.getGroupsAttributeName());
        assertEquals(86400, samlSecurityRealm.getMaximumAuthenticationLifetime().longValue());
        assertEquals("none", samlSecurityRealm.getUsernameCaseConversion());
        assertEquals("urn:mace:dir:attribute-def:uid", samlSecurityRealm.getUsernameAttributeName());
        assertTrue(
                samlSecurityRealm.getIdpMetadataConfiguration().getIdpMetadata().startsWith("<?xml version"));
        assertEquals("/home/jdk/keystore", samlSecurityRealm.getEncryptionData().getKeystorePath());
        assertEquals(
                Secret.fromString("changeitks"),
                samlSecurityRealm.getEncryptionData().getKeystorePassword());
        assertEquals(
                Secret.fromString("changeitpk"),
                samlSecurityRealm.getEncryptionData().getPrivateKeyPassword());
        assertEquals(true, samlSecurityRealm.getAdvancedConfiguration().getForceAuthn());
        assertEquals(
                "anotherContext", samlSecurityRealm.getAdvancedConfiguration().getAuthnContextClassRef());
        assertEquals("spEntityId", samlSecurityRealm.getAdvancedConfiguration().getSpEntityId());
        assertEquals(SAML2_REDIRECT_BINDING_URI, samlSecurityRealm.getBinding());
    }

    @LocalData("testHugeNumberOfUsers")
    @WithTimeout(240)
    @Test
    void testLoadGroupByGroupname() {
        assertEquals(
                "role500",
                samlSecurityRealm.loadGroupByGroupname("role500", true).getName());
    }

    @LocalData("testHugeNumberOfUsers")
    @WithTimeout(240)
    @Test
    void testLoadUserByUsername() {
        assertEquals("tesla", samlSecurityRealm.loadUserByUsername2("tesla").getUsername());
    }

    @SuppressWarnings("deprecation")
    @LocalData("testReadSimpleConfiguration")
    @Test
    void testGetters() throws IOException {
        SamlPluginConfig samlPluginConfig = new SamlPluginConfig(
                samlSecurityRealm.getDisplayNameAttributeName(),
                samlSecurityRealm.getGroupsAttributeName(),
                samlSecurityRealm.getMaximumAuthenticationLifetime(),
                samlSecurityRealm.getEmailAttributeName(),
                samlSecurityRealm.getIdpMetadataConfiguration(),
                samlSecurityRealm.getUsernameCaseConversion(),
                samlSecurityRealm.getUsernameAttributeName(),
                samlSecurityRealm.getLogoutUrl(),
                samlSecurityRealm.getBinding(),
                samlSecurityRealm.getEncryptionData(),
                samlSecurityRealm.getAdvancedConfiguration(),
                samlSecurityRealm.getProperties());
        assertEquals(
                samlPluginConfig.toString(),
                samlSecurityRealm.getSamlPluginConfig().toString());

        assertTrue(
                new SamlAdvancedConfiguration(null, null, null, null).toString().contains("SamlAdvancedConfiguration"));
        assertTrue(
                new SamlAdvancedConfiguration(true, null, null, null).toString().contains("SamlAdvancedConfiguration"));
        assertTrue(new SamlAdvancedConfiguration(true, "", "", "").toString().contains("SamlAdvancedConfiguration"));

        SimpleGrantedAuthority authority = new SimpleGrantedAuthority("role001");
        assertEquals("role001", authority.toString());

        SamlUserDetails userDetails = new SamlUserDetails("tesla", Collections.singletonList(authority));
        assertTrue(userDetails.toString().contains("tesla")
                && userDetails.toString().contains("role001"));

        assertThat(
                new SamlEncryptionData(null, null, null, null, false, false).toString(),
                containsString("SamlEncryptionData"));
        assertThat(
                new SamlEncryptionData("", Secret.fromString(""), Secret.fromString(""), "", false, false).toString(),
                containsString("SamlEncryptionData"));

        assertFalse(new SamlFileResource("fileNotExists").exists());
        SamlFileResource file = new SamlFileResource("fileWillExists", "data");
        assertTrue(file.exists());
        assertTrue(IOUtils.toByteArray(file.getInputStream()).length > 0);
        IOUtils.write("data1", file.getOutputStream(), StandardCharsets.UTF_8);
        assertTrue(IOUtils.toByteArray(file.getInputStream()).length > 0);
        //noinspection ResultOfMethodCallIgnored
        file.getFile().delete();
    }

    @LocalData
    @Test
    void samlProfileWithEmptyGroups() {
        logs.capture(1);
        SAML2Profile samlProfile = new SAML2Profile();
        ArrayList<String> samlGroups = new ArrayList<>();
        samlGroups.add("group-1");
        samlGroups.add("");
        samlGroups.add("");
        samlGroups.add("");
        samlGroups.add("group-5");
        samlProfile.addAttribute(samlSecurityRealm.getGroupsAttributeName(), samlGroups);
        samlProfile.addAttribute(samlSecurityRealm.getUsernameAttributeName(), "user123");
        List<GrantedAuthority> grantedAuthorities = samlSecurityRealm.loadGrantedAuthorities(samlProfile);
        assertThat(grantedAuthorities, not(hasItem(blankGrantedAuthority())));
        List<LogRecord> records = logs.getRecords();
        assertThat(records, hasSize(1));
        assertThat(
                records.get(0).getMessage(), allOf(containsString("Found 3 empty groups"), containsString("user123")));
    }

    // config.xml from saml-plugin 0.14
    @Test
    @LocalData
    void upgradeIDPMetadataFileTest() throws IOException {
        // after upgrading a new file should be automatically created under JENKINS_HOME
        // without user interaction

        String idpMetadata = FileUtils.readFileToString(
                new File(SamlSecurityRealm.getIDPMetadataFilePath()), StandardCharsets.UTF_8);
        String configuredMetadata = ((SamlSecurityRealm)
                        jenkinsRule.getInstance().getSecurityRealm())
                .getIdpMetadataConfiguration()
                .getIdpMetadata();
        idpMetadata = idpMetadata.replace(" ", ""); // remove spaces
        idpMetadata = idpMetadata.replace("\\n", ""); // remove new lines
        configuredMetadata = configuredMetadata.replace(" ", ""); // remove spaces
        configuredMetadata = configuredMetadata.replace("\\n", ""); // remove new lines
        assertThat(idpMetadata, equalTo(configuredMetadata));
    }

    @Issue("https://github.com/jenkinsci/saml-plugin/issues/787")
    @LocalData("testReadSimpleConfiguration")
    @Test
    void testUserAndGroupIdStrategies() throws Exception {
        assertThat(samlSecurityRealm.getUserIdStrategy(), instanceOf(IdStrategy.CaseInsensitive.class));
        assertThat(samlSecurityRealm.getGroupIdStrategy(), instanceOf(IdStrategy.CaseInsensitive.class));

        User user = User.getById("JoeBlogs", true);
        LastGrantedAuthoritiesProperty lastGranted = new LastGrantedAuthoritiesProperty();
        user.addProperty(lastGranted);
        lastGranted.update(new SamlAuthenticationToken(
                new SamlUserDetails("JoeBlogs", List.of(new SimpleGrantedAuthority("Developers")))));

        // Case-insensitive user and group lookups honor configured IdStrategy.
        var detailsCaseInsensitive = samlSecurityRealm.loadUserByUsername2("joeblogs");
        assertTrue(detailsCaseInsensitive.getAuthorities().contains(new SimpleGrantedAuthority("Developers")));
        User.getById("userWithoutProps", true);
        GroupDetails groupCaseInsensitive = samlSecurityRealm.loadGroupByGroupname2("developers", true);
        assertEquals(Set.of("JoeBlogs"), groupCaseInsensitive.getMembers());
        assertEquals(Set.of(), new SamlGroupDetails(null).getMembers());

        // Active SAML authentication returns existing details only when username matches userIdStrategy.
        SamlAuthenticationToken sessionAuth = new SamlAuthenticationToken(
                new SamlUserDetails("JoeBlogs", List.of(new SimpleGrantedAuthority("SessionRole"))));
        try (var ignored = ACL.as2(sessionAuth)) {
            assertTrue(samlSecurityRealm
                    .loadUserByUsername2("joeblogs")
                    .getAuthorities()
                    .contains(new SimpleGrantedAuthority("SessionRole")));
            var differentUser = samlSecurityRealm.loadUserByUsername2("userWithoutProps");
            assertFalse(differentUser.getAuthorities().contains(new SimpleGrantedAuthority("SessionRole")));
        }

        // Switching group strategy independently enforces case sensitivity for groups while users stay insensitive.
        samlSecurityRealm.setGroupIdStrategy(new IdStrategy.CaseSensitive());
        assertThat(samlSecurityRealm.getUserIdStrategy(), instanceOf(IdStrategy.CaseInsensitive.class));
        assertThat(samlSecurityRealm.getGroupIdStrategy(), instanceOf(IdStrategy.CaseSensitive.class));
        assertThrows(
                UserMayOrMayNotExistException2.class,
                () -> samlSecurityRealm.loadGroupByGroupname2("developers", true));
        assertEquals(
                Set.of("JoeBlogs"),
                samlSecurityRealm.loadGroupByGroupname2("Developers", true).getMembers());

        // Switching user strategy to CaseSensitive affects user details and defaults group strategy unless overridden.
        samlSecurityRealm.setUserIdStrategy(new IdStrategy.CaseSensitive());
        samlSecurityRealm.setGroupIdStrategy(null);
        // Before User.rekey(), a mismatched-case lookup resolves the stale User entry without copying stored roles.
        assertFalse(samlSecurityRealm
                .loadUserByUsername2("joeblogs")
                .getAuthorities()
                .contains(new SimpleGrantedAuthority("Developers")));
        User.rekey();
        assertThat(samlSecurityRealm.getGroupIdStrategy(), instanceOf(IdStrategy.CaseSensitive.class));
        assertThrows(UserMayOrMayNotExistException2.class, () -> samlSecurityRealm.loadUserByUsername2("joeblogs"));
        assertTrue(samlSecurityRealm
                .loadUserByUsername2("JoeBlogs")
                .getAuthorities()
                .contains(new SimpleGrantedAuthority("Developers")));

        // UI form round-trip binds userIdStrategy and groupIdStrategy cleanly.
        jenkinsRule.jenkins.setAuthorizationStrategy(AuthorizationStrategy.UNSECURED);
        jenkinsRule.submit(
                jenkinsRule.createWebClient().goTo("configureSecurity").getFormByName("config"));
        SamlSecurityRealm reloaded = (SamlSecurityRealm) jenkinsRule.jenkins.getSecurityRealm();
        assertThat(reloaded.getUserIdStrategy(), instanceOf(IdStrategy.CaseSensitive.class));
        assertThat(reloaded.getGroupIdStrategy(), instanceOf(IdStrategy.CaseSensitive.class));
    }

    private static BlankGrantedAuthorityTypeSafeMatcher blankGrantedAuthority() {
        return new BlankGrantedAuthorityTypeSafeMatcher();
    }

    private static class BlankGrantedAuthorityTypeSafeMatcher extends TypeSafeMatcher<GrantedAuthority> {
        @Override
        public void describeTo(Description description) {
            description.appendText("a blank authority");
        }

        @Override
        protected boolean matchesSafely(GrantedAuthority item) {
            return StringUtils.isBlank(item.getAuthority());
        }
    }
}
