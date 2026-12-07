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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jenkins.security.csp.CspBuilder;
import jenkins.security.csp.Directive;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.jvnet.hudson.test.recipes.LocalData;

@WithJenkins
class SamlIdpCspContributorTest {

    /**
     * When SAML is configured with IdP metadata that contains a SingleSignOnService,
     * the contributor must add the IdP's origin to form-action.
     */
    @LocalData
    @Test
    void addsIdpOriginToFormAction(JenkinsRule r) {
        SamlIdpCspContributor contributor = new SamlIdpCspContributor();
        CspBuilder builder = new CspBuilder().withDefaultContributions();

        contributor.apply(builder);

        String policy = builder.build();
        // The SSO Location in the fixture is https://idp.example.com:8443/...
        assertTrue(
                policy.contains("https://idp.example.com:8443"),
                "Expected form-action to contain IdP origin, got: " + policy);
    }

    /**
     * When SAML is not the active security realm, the contributor must not modify form-action.
     */
    @Test
    void doesNothingWhenSamlNotConfigured(JenkinsRule r) {
        // JenkinsRule default realm is not SamlSecurityRealm
        SamlIdpCspContributor contributor = new SamlIdpCspContributor();
        CspBuilder builder = new CspBuilder().withDefaultContributions();
        String before = builder.build();

        contributor.apply(builder);

        String after = builder.build();
        assertFalse(
                after.contains("idp.example.com"), "Contributor must not add anything when SAML realm is not active");
        assertTrue(after.contains(Directive.FORM_ACTION), "Default form-action directive should still be present");
        assertEquals(
                extractFormAction(before),
                extractFormAction(after),
                "form-action should be unchanged when SAML is not configured");
    }

    private static String extractFormAction(String policy) {
        for (String part : policy.split(";")) {
            if (part.trim().startsWith(Directive.FORM_ACTION)) {
                return part.trim();
            }
        }
        return "";
    }
}
