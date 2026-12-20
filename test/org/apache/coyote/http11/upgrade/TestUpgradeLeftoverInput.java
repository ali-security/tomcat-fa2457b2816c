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
package org.apache.coyote.http11.upgrade;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.net.SocketFactory;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import static org.apache.catalina.startup.SimpleHttpClient.CRLF;

import org.apache.catalina.Context;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.coyote.Processor;
import org.apache.coyote.UpgradeToken;
import org.apache.coyote.http11.Http11AprProtocol;
import org.apache.coyote.http11.Http11Nio2Protocol;
import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Checks that the input that follows an HTTP upgrade request on the same
 * connection (the leftover input) is passed to the upgraded connection intact
 * even if the HTTP/1.1 processor that read it is re-used by another connection
 * before the upgrade processor has been created.
 */
public class TestUpgradeLeftoverInput extends TomcatBaseTest {

    private static final String MESSAGE = "This is a test.";

    private static volatile CountDownLatch upgradeStarted;
    private static volatile CountDownLatch otherRequestComplete;


    @Override
    protected String getProtocol() {
        String protocol = super.getProtocol();
        if (protocol.contains("Nio2")) {
            return TesterHttp11Nio2Protocol.class.getName();
        } else if (protocol.contains("Apr")) {
            return TesterHttp11AprProtocol.class.getName();
        } else {
            return TesterHttp11NioProtocol.class.getName();
        }
    }


    @Test
    public void testLeftoverInputNotSharedWithOtherConnection() throws Exception {
        upgradeStarted = new CountDownLatch(1);
        otherRequestComplete = new CountDownLatch(1);

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "upgrade", new UpgradeServlet());
        ctx.addServletMappingDecoded("/upgrade", "upgrade");
        Tomcat.addServlet(ctx, "other", new TesterServlet());
        ctx.addServletMappingDecoded("/other", "other");

        tomcat.start();

        // Connection A: HTTP upgrade request immediately followed (in the same
        // write) by the first message for the upgraded protocol. The message
        // is read by the HTTP/1.1 processor and becomes leftover input.
        Socket socket = SocketFactory.getDefault().createSocket("localhost", getPort());
        socket.setSoTimeout(10000);
        Writer writer = new OutputStreamWriter(socket.getOutputStream(),
                StandardCharsets.ISO_8859_1);
        BufferedReader reader = new BufferedReader(new InputStreamReader(
                socket.getInputStream(), StandardCharsets.ISO_8859_1));

        writer.write("GET /upgrade HTTP/1.1" + CRLF +
                "Host: localhost" + CRLF +
                CRLF +
                MESSAGE + "\n");
        writer.flush();

        // Wait until connection A is being switched to the upgrade processor
        Assert.assertTrue(upgradeStarted.await(10, TimeUnit.SECONDS));

        // Connection B: an unrelated request that will use any HTTP/1.1
        // processor released by connection A
        try {
            ByteChunk res = new ByteChunk();
            int rc = getUrl("http://localhost:" + getPort() +
                    "/other?padding=0123456789012345678901234567890123456789",
                    res, null);
            Assert.assertEquals(HttpServletResponse.SC_OK, rc);
            Assert.assertEquals("OK", res.toString());
        } finally {
            otherRequestComplete.countDown();
        }

        // Connection A has been upgraded
        String status = reader.readLine();
        Assert.assertNotNull(status);
        Assert.assertEquals("101", getStatusCode(status));
        // Skip the remaining response headers
        String line = reader.readLine();
        while (line != null && line.length() > 0) {
            line = reader.readLine();
        }

        writer.flush();
        socket.shutdownOutput();

        // The leftover input must be echoed back, not data from connection B
        String response = reader.readLine();
        Assert.assertEquals(MESSAGE, response);

        socket.close();
    }


    private static void pauseUpgrade() {
        CountDownLatch started = upgradeStarted;
        CountDownLatch complete = otherRequestComplete;
        if (started == null || complete == null) {
            return;
        }
        started.countDown();
        try {
            complete.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }


    private static class UpgradeServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            req.upgrade(TestUpgrade.EchoBlocking.class);
        }
    }


    public static class TesterHttp11NioProtocol extends Http11NioProtocol {
        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            pauseUpgrade();
            return super.createUpgradeProcessor(socket, upgradeToken);
        }
    }


    public static class TesterHttp11Nio2Protocol extends Http11Nio2Protocol {
        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            pauseUpgrade();
            return super.createUpgradeProcessor(socket, upgradeToken);
        }
    }


    public static class TesterHttp11AprProtocol extends Http11AprProtocol {
        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            pauseUpgrade();
            return super.createUpgradeProcessor(socket, upgradeToken);
        }
    }
}
