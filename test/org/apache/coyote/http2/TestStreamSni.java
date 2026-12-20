/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.http2.HpackDecoder.HeaderEmitter;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;

/**
 * Tests that the HTTP/2 <code>:authority</code> pseudo header is matched with
 * the SNI host name used for the TLS handshake.
 *
 * <p>
 * Without that matching a client can complete the TLS handshake against the
 * <code>SSLHostConfig</code> of one virtual host - for example one that does
 * not request a client certificate - and then send HTTP/2 requests for a
 * different virtual host that is protected by a <code>SSLHostConfig</code>
 * that does require one.
 */
public class TestStreamSni {

    private static Http2UpgradeHandler createHandler(String sniHostName, boolean sslEnabled,
            boolean strictSni) {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setSSLEnabled(sslEnabled);
        // A default configuration is always present when SSL is in use
        addSslHostConfig(endpoint, endpoint.getDefaultSSLHostConfigName());
        addSslHostConfig(endpoint, "localhost");
        addSslHostConfig(endpoint, "foobar");
        if (!strictSni) {
            Assert.assertTrue(endpoint.setProperty("strictSni", "false"));
        }

        NioEndpoint.NioSocketWrapper socketWrapper =
                new NioEndpoint.NioSocketWrapper(new NioChannel(null, null), endpoint);
        // The SNI host name the client sent in the TLS handshake
        socketWrapper.setSniHostName(sniHostName);

        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);
        handler.setSocketWrapper(socketWrapper);
        return handler;
    }


    private static void addSslHostConfig(NioEndpoint endpoint, String hostName) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setHostName(hostName);
        endpoint.addSslHostConfig(sslHostConfig);
    }


    private static Stream startRequest(Http2UpgradeHandler handler, String authority) {
        Stream stream = new Stream(Integer.valueOf(1), handler);
        emitRequestHeaders(stream, authority);
        return stream;
    }


    private static void emitRequestHeaders(HeaderEmitter emitter, String authority) {
        emitter.emitHeader(":method", "GET", false);
        emitter.emitHeader(":scheme", "https", false);
        emitter.emitHeader(":path", "/", false);
        if (authority != null) {
            emitter.emitHeader(":authority", authority, false);
        }
    }


    /*
     * Sends the request headers through the connection the same way the
     * Http2Parser does. The request is rejected once the end of the headers
     * has been reached, before it is passed to the container for processing.
     */
    private static void assertRequestRejected(Http2UpgradeHandler handler, String authority)
            throws Exception {
        HeaderEmitter emitter = handler.headersStart(1);
        emitRequestHeaders(emitter, authority);
        try {
            handler.headersEnd(1);
            Assert.fail("The :authority [" + authority + "] must not be accepted with the SNI host name [" +
                    handler.getSniHostName() + "]");
        } catch (ConnectionException expected) {
            // Expected
        }
    }


    private static void assertRejected(Stream stream) {
        try {
            stream.checkSni();
            Assert.fail("The :authority [" + stream.getCoyoteRequest().serverName() +
                    "] must not be accepted");
        } catch (ConnectionException expected) {
            // Expected
        }
    }


    @Test
    public void testSniHostNameExposedByHandler() {
        Http2UpgradeHandler handler = createHandler("localhost", true, true);
        Assert.assertEquals("localhost", handler.getSniHostName());
    }


    /**
     * The vulnerability. The TLS handshake selects the SSLHostConfig for
     * [localhost] but the request then claims to be for the virtual host
     * [foobar] which has a different - potentially more strictly protected -
     * SSLHostConfig. This has to be rejected.
     */
    @Test
    public void testAuthorityDoesNotMatchSniIsRejected() throws Exception {
        assertRequestRejected(createHandler("localhost", true, true), "foobar");
        assertRejected(startRequest(createHandler("localhost", true, true), "foobar"));
    }


    @Test
    public void testAuthorityWithPortDoesNotMatchSniIsRejected() throws Exception {
        assertRequestRejected(createHandler("localhost", true, true), "foobar:8443");
        assertRejected(startRequest(createHandler("localhost", true, true), "foobar:8443"));
    }


    @Test
    public void testAbsoluteAuthorityDoesNotMatchSniIsRejected() throws Exception {
        assertRequestRejected(createHandler("localhost", true, true), "foobar.");
        assertRejected(startRequest(createHandler("localhost", true, true), "FooBar.:8443"));
    }


    /**
     * The same bypass, but attempted without sending SNI at all so that the
     * connection uses the default SSLHostConfig.
     */
    @Test
    public void testNoSniAndAuthorityIsNotTheDefaultConfigIsRejected() throws Exception {
        assertRequestRejected(createHandler(null, true, true), "foobar");
        assertRejected(startRequest(createHandler(null, true, true), "foobar"));
    }


    /**
     * There is no fall-back to a host header for HTTP/2 so a request without
     * an :authority pseudo header is mapped to the default host. That has to
     * be rejected if SNI selected a different SSLHostConfig.
     */
    @Test
    public void testNoAuthorityIsRejected() throws Exception {
        assertRequestRejected(createHandler("localhost", true, true), null);
        assertRejected(startRequest(createHandler("foobar", true, true), null));
    }


    /**
     * Every request must provide an authority, either an :authority pseudo
     * header or a host header.
     */
    @Test
    public void testNoSniAndNoAuthorityIsRejected() throws Exception {
        assertRejected(startRequest(createHandler(null, true, true), null));
        assertRejected(startRequest(createHandler(null, false, true), null));
    }


    @Test
    public void testNoSniAndHostHeaderOnlyIsAllowed() throws Exception {
        // Both use the default configuration
        Stream stream = startRequest(createHandler(null, true, true), null);
        stream.emitHeader("host", "localhost", false);
        stream.checkSni();
    }


    @Test
    public void testAuthorityMatchesSniIsAllowed() throws Exception {
        Stream stream = startRequest(createHandler("localhost", true, true), "localhost:8443");
        stream.checkSni();
        Assert.assertEquals("localhost", stream.getCoyoteRequest().serverName().toString());
        Assert.assertEquals(8443, stream.getCoyoteRequest().getServerPort());

        // Host names are not case sensitive
        stream = startRequest(createHandler("LocalHost", true, true), "localhost");
        stream.checkSni();
        Assert.assertEquals("localhost", stream.getCoyoteRequest().serverName().toString());

        stream = startRequest(createHandler("localhost", true, true), "LOCALHOST");
        stream.checkSni();

        // Absolute host names are allowed
        stream = startRequest(createHandler("localhost", true, true), "localhost.:8443");
        stream.checkSni();
    }


    @Test
    public void testSameSslHostConfigIsAllowed() throws Exception {
        // Neither name has a dedicated configuration so both use the default
        Stream stream = startRequest(createHandler("unknown1", true, true), "unknown2");
        stream.checkSni();
        Assert.assertEquals("unknown2", stream.getCoyoteRequest().serverName().toString());
    }


    @Test
    public void testStrictSniDisabled() throws Exception {
        // The check is opt-out for users that relied on the old behaviour
        Stream stream = startRequest(createHandler("localhost", true, false), "foobar");
        stream.checkSni();
        Assert.assertEquals("foobar", stream.getCoyoteRequest().serverName().toString());
    }


    @Test
    public void testNotSslEnabled() throws Exception {
        // Nothing to check on a plain text (h2c) connection
        Stream stream = startRequest(createHandler(null, false, true), "foobar");
        stream.checkSni();
        Assert.assertEquals("foobar", stream.getCoyoteRequest().serverName().toString());
    }
}
