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
import hudson.model.UnprotectedRootAction;
import java.io.IOException;
import org.kohsuke.stapler.StaplerResponse2;
import org.kohsuke.stapler.verb.GET;

/**
 * Unprotected endpoint that serves the SAML POST form auto-submit script.
 *
 * <p>The {@code saml2-post-binding.vm} override references this endpoint for the
 * auto-submit JS so that the script loads without authentication (Jenkins' static
 * plugin resources require a session, but this action is unprotected).
 */
@Extension
public class SamlIdpProxyAction implements UnprotectedRootAction {

    static final String URL_NAME = "samlIdpProxy";

    // Submit immediately if document already loaded, otherwise wait for load event.
    // Both branches are needed: the script tag is at end of <body> so readyState
    // may be 'complete' by the time the script executes.
    static final String SUBMIT_JS = """
            if (document.readyState === 'complete') {
                document.getElementById('samlPostForm').submit();
            } else {
                window.addEventListener('load', function () {
                    document.getElementById('samlPostForm').submit();
                });
            }
            """;

    @Override
    public String getUrlName() {
        return URL_NAME;
    }

    @Override
    public String getDisplayName() {
        return null;
    }

    @Override
    public String getIconFileName() {
        return null;
    }

    /**
     * Serves the form auto-submit script.
     * Accessible without authentication because this action is {@link UnprotectedRootAction}.
     */
    @GET
    public void doJs(StaplerResponse2 response) throws IOException {
        response.setContentType("application/javascript");
        response.setHeader("Cache-Control", "no-store");
        response.getWriter().write(SUBMIT_JS);
    }
}
