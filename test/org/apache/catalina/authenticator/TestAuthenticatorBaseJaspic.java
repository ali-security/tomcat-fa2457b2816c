/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.authenticator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.message.AuthException;
import javax.security.auth.message.AuthStatus;
import javax.security.auth.message.MessageInfo;
import javax.security.auth.message.MessagePolicy;
import javax.security.auth.message.config.AuthConfigFactory;
import javax.security.auth.message.config.AuthConfigProvider;
import javax.security.auth.message.config.ServerAuthConfig;
import javax.security.auth.message.module.ServerAuthModule;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.jaspic.SimpleAuthConfigProvider;
import org.apache.catalina.realm.GenericPrincipal;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests for the Jakarta Authentication (JASPIC) handling in
 * {@link AuthenticatorBase}.
 */
public class TestAuthenticatorBaseJaspic extends TomcatBaseTest {

    private static final String MODULE_KEY = "org.apache.catalina.authenticator.jaspic.ServerAuthModule.1";

    private static final String MODULE_ID_HEADER = "X-Tester-Module-Id";

    private static final List<String> INITIALISED_MODULES =
            Collections.synchronizedList(new ArrayList<String>());
    private static final List<String> CLEANED_SUBJECT_MODULES =
            Collections.synchronizedList(new ArrayList<String>());

    private final List<String> registrationIDs = new ArrayList<>();


    @Before
    public void clearRecords() {
        INITIALISED_MODULES.clear();
        CLEANED_SUBJECT_MODULES.clear();
    }


    @After
    public void removeRegistrations() {
        for (String registrationID : registrationIDs) {
            AuthConfigFactory.getFactory().removeRegistration(registrationID);
        }
        registrationIDs.clear();
    }


    /*
     * CVE-2024-52316. A ServerAuthContext that fails with an exception
     * without setting an HTTP status code must not result in a successful
     * (200) response.
     */
    @Test
    public void testValidateRequestAuthException() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "servlet", new TesterServlet());
        ctx.addServletMappingDecoded("/", "servlet");

        tomcat.start();

        registerProvider(TesterServerAuthModuleException.class, ctx);

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/", bc, null);

        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertNotEquals("OK", bc.toString());
    }


    /*
     * CVE-2026-75973. When several web applications share one
     * SimpleAuthConfigProvider, each one must use its own ServerAuthConfig
     * (and therefore its own ServerAuthModule instances) rather than the one
     * created for the first web application to authenticate a request.
     */
    @Test
    public void testSharedProviderUsesServerAuthConfigOfEachContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterServlet());
        Context ctxB = addContext(tomcat, "/b", new TesterServlet());

        tomcat.start();

        SimpleAuthConfigProvider provider =
                new SimpleAuthConfigProvider(createProperties(TesterServerAuthModuleId.class), null);
        registerProvider(ctxA, provider);
        registerProvider(ctxB, provider);

        String moduleA = doRequest("/a");
        String moduleB = doRequest("/b");

        Assert.assertNotEquals("Web applications must not share a ServerAuthModule", moduleA, moduleB);
        Assert.assertEquals(2, INITIALISED_MODULES.size());
    }


    /*
     * The ServerAuthConfig, and with it the ServerAuthModule instances, is
     * created once per web application and then re-used, for requests that
     * are authenticated by the Authenticator and for calls to
     * HttpServletRequest.authenticate().
     */
    @Test
    public void testServerAuthConfigCreatedOncePerContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterAuthenticateServlet());
        Context ctxB = addContext(tomcat, "/b", new TesterAuthenticateServlet());

        tomcat.start();

        SimpleAuthConfigProvider provider =
                new SimpleAuthConfigProvider(createProperties(TesterServerAuthModuleId.class), null);
        registerProvider(ctxA, provider);
        registerProvider(ctxB, provider);

        String moduleA = doRequest("/a");
        String moduleB = doRequest("/b");
        Assert.assertNotEquals(moduleA, moduleB);
        for (int i = 0; i < 3; i++) {
            Assert.assertEquals(moduleA, doRequest("/a"));
            Assert.assertEquals(moduleB, doRequest("/b"));
        }

        Assert.assertEquals(2, INITIALISED_MODULES.size());
        Assert.assertTrue(INITIALISED_MODULES.contains(moduleA));
        Assert.assertTrue(INITIALISED_MODULES.contains(moduleB));
    }


    /*
     * HttpServletRequest.logout() must clean the Subject with the
     * ServerAuthConfig of the web application.
     */
    @Test
    public void testLogoutUsesServerAuthConfigOfContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterServlet());
        Context ctxB = addContext(tomcat, "/b", new TesterLogoutServlet());

        tomcat.start();

        SimpleAuthConfigProvider provider =
                new SimpleAuthConfigProvider(createProperties(TesterServerAuthModuleId.class), null);
        registerProvider(ctxA, provider);
        registerProvider(ctxB, provider);

        String moduleA = doRequest("/a");
        String moduleB = doRequest("/b");
        Assert.assertNotEquals(moduleA, moduleB);

        Assert.assertEquals(Collections.singletonList(moduleB), CLEANED_SUBJECT_MODULES);
    }


    /*
     * If the provider cannot create a ServerAuthConfig the request fails with
     * a 500 response and the ServerAuthConfig is created again for the next
     * request.
     */
    @Test
    public void testServerAuthConfigFailureIsRetried() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterServlet());

        tomcat.start();

        registerProvider(ctxA,
                new TesterFailOnceAuthConfigProvider(createProperties(TesterServerAuthModuleId.class)));

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/a/", bc, null);
        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertFalse(bc.toString(), bc.toString().contains("Exception"));

        Assert.assertNotNull(doRequest("/a"));
    }


    private static Context addContext(Tomcat tomcat, String contextPath, HttpServlet servlet) {
        Context ctx = tomcat.addContext(contextPath, null);
        Tomcat.addServlet(ctx, "servlet", servlet);
        ctx.addServletMappingDecoded("/", "servlet");
        return ctx;
    }


    private String doRequest(String contextPath) throws IOException {
        ByteChunk bc = new ByteChunk();
        Map<String,List<String>> resHeaders = new HashMap<>();
        int rc = getUrl("http://localhost:" + getPort() + contextPath + "/", bc, resHeaders);
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("OK", bc.toString());
        List<String> values = resHeaders.get(MODULE_ID_HEADER);
        Assert.assertNotNull(values);
        Assert.assertEquals(1, values.size());
        return values.get(0);
    }


    private static Map<String,String> createProperties(Class<? extends ServerAuthModule> moduleClass) {
        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, moduleClass.getName());
        return properties;
    }


    /*
     * This version's AuthConfigFactoryImpl only matches an exact
     * layer:appContext registration (no null wildcard), so register for the
     * started context's "HttpServlet" layer and application context id.
     */
    private void registerProvider(Class<? extends ServerAuthModule> moduleClass, Context ctx) {
        registerProvider(ctx, new SimpleAuthConfigProvider(createProperties(moduleClass), null));
    }


    private void registerProvider(Context ctx, AuthConfigProvider provider) {
        ServletContext servletContext = ctx.getServletContext();
        String appContext = servletContext.getVirtualServerName() + " " + servletContext.getContextPath();
        registrationIDs.add(AuthConfigFactory.getFactory().registerConfigProvider(
                provider, "HttpServlet", appContext, "Test"));
    }


    public abstract static class TesterServerAuthModuleBase implements ServerAuthModule {

        protected CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }
    }


    public static class TesterServerAuthModuleException extends TesterServerAuthModuleBase {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            // Fail without setting an HTTP status code
            throw new AuthException();
        }
    }


    /*
     * Authenticates every request as a user specific to the module instance,
     * identifies the module instance that handled the request via a response
     * header and records which module instances were initialised and which
     * cleaned a Subject.
     */
    public static class TesterServerAuthModuleId extends TesterServerAuthModuleBase {

        private static final AtomicInteger COUNTER = new AtomicInteger();

        private final String id = Integer.toString(COUNTER.incrementAndGet());

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            super.initialize(requestPolicy, responsePolicy, handler, options);
            INITIALISED_MODULES.add(id);
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            ((HttpServletResponse) messageInfo.getResponseMessage()).setHeader(MODULE_ID_HEADER, id);
            clientSubject.getPrivateCredentials().add(
                    new GenericPrincipal("user" + id, null, Collections.<String>emptyList()));
            return AuthStatus.SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            CLEANED_SUBJECT_MODULES.add(id);
        }
    }


    /*
     * Fails to create a ServerAuthConfig the first time it is asked for one.
     */
    public static class TesterFailOnceAuthConfigProvider extends SimpleAuthConfigProvider {

        private final AtomicBoolean failed = new AtomicBoolean(false);

        public TesterFailOnceAuthConfigProvider(Map<String,String> properties) {
            super(properties, null);
        }

        @Override
        public ServerAuthConfig getServerAuthConfig(String layer, String appContext,
                CallbackHandler handler) throws AuthException {
            if (failed.compareAndSet(false, true)) {
                throw new AuthException();
            }
            return super.getServerAuthConfig(layer, appContext, handler);
        }
    }


    /*
     * Authenticates the request (again) with HttpServletRequest.authenticate().
     */
    public static class TesterAuthenticateServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            if (req.authenticate(resp)) {
                resp.setContentType("text/plain");
                resp.getWriter().print("OK");
            }
        }
    }


    /*
     * Logs the authenticated user out with HttpServletRequest.logout().
     */
    public static class TesterLogoutServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            req.logout();
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }
}
