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
package org.apache.catalina.connector;

import java.io.BufferedInputStream;
import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Globals;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

public class TestSendFile extends TomcatBaseTest{

    public static final int ITERATIONS = 10;
    public static final int EXPECTED_CONTENT_LENGTH = 100000;

    /*
     * Large enough that the sendfile can not be completed by the processor
     * thread and has to be handed off to the poller (or equivalent).
     */
    private static final int LARGE_CONTENT_LENGTH = 16 * 1024 * 1024;
    private static final int CLIENT_READ_DELAY = 500;
    private static final int CLIENT_SO_TIMEOUT = 10000;

    @Test
    public void testSendFile() throws Exception {

        Tomcat tomcat = getTomcatInstance();

        Context root = tomcat.addContext("", TEMP_DIR);

        File[] files = new File[ITERATIONS];
        for (int i=0; i<ITERATIONS; i++) {
            files[i] = generateFile(TEMP_DIR, "-"+i, EXPECTED_CONTENT_LENGTH * (i+1));
        }
        try {

            for (int i=0; i<ITERATIONS; i++) {
                WritingServlet servlet = new WritingServlet(files[i]);
                Tomcat.addServlet(root, "servlet" + i, servlet);
                root.addServletMappingDecoded("/servlet" + i, "servlet" + i);
            }

            tomcat.start();

            ByteChunk bc = new ByteChunk();
            Map<String, List<String>> respHeaders = new HashMap<>();
            for (int i=0; i<ITERATIONS; i++) {
                long start = System.currentTimeMillis();
                int rc = getUrl("http://localhost:" + getPort() + "/servlet" + i, bc, null, respHeaders);
                assertEquals(HttpServletResponse.SC_OK, rc);
                System.out.println("Client received "+bc.getLength() + " bytes in "+(System.currentTimeMillis()-start)+" ms.");
                assertEquals(EXPECTED_CONTENT_LENGTH * (i+1), bc.getLength());

                bc.recycle();
            }
        } finally {
            for (File f : files) {
                f.delete();
            }
        }
    }


    /*
     * A sendfile response that is not completed by the processor thread is
     * completed asynchronously by the poller (or equivalent). The keep-alive
     * connection must then continue to be processed with every response
     * matching the request that triggered it (CVE-2017-5651).
     */
    @Test
    public void testKeepAliveAfterSendfile() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        File file = setUpSendfileContext(tomcat, "-keepalive");
        try {
            tomcat.start();

            try (Socket socket = new Socket("localhost", getPort())) {
                socket.setSoTimeout(CLIENT_SO_TIMEOUT);
                OutputStream os = socket.getOutputStream();
                InputStream is = new BufferedInputStream(socket.getInputStream());

                for (int i = 0; i < 3; i++) {
                    writeRequests(os, "/sendfile");
                    // Don't read straight away so the network buffers fill
                    // and the sendfile can't complete on the processor thread
                    Thread.sleep(CLIENT_READ_DELAY);
                    readResponse(is, file.length());

                    writeRequests(os, "/id?id=" + i);
                    assertEquals("id=" + i, readResponse(is, -1));
                }
            }
        } finally {
            file.delete();
        }
    }


    /*
     * Requests pipelined behind a request that is served with sendfile must
     * not be lost when the sendfile completes asynchronously. If they are,
     * responses are associated with the wrong requests (CVE-2017-5647).
     */
    @Test
    public void testPipelinedRequestsAfterSendfile() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        File file = setUpSendfileContext(tomcat, "-pipelined");
        try {
            tomcat.start();

            try (Socket socket = new Socket("localhost", getPort())) {
                socket.setSoTimeout(CLIENT_SO_TIMEOUT);
                OutputStream os = socket.getOutputStream();
                InputStream is = new BufferedInputStream(socket.getInputStream());

                for (int i = 0; i < 2; i++) {
                    writeRequests(os, "/sendfile", "/id?id=B" + i, "/id?id=C" + i);
                    // Don't read straight away so the network buffers fill
                    // and the sendfile can't complete on the processor thread
                    Thread.sleep(CLIENT_READ_DELAY);
                    readResponse(is, file.length());
                    assertEquals("id=B" + i, readResponse(is, -1));
                    assertEquals("id=C" + i, readResponse(is, -1));
                }

                // The connection must still be usable
                writeRequests(os, "/id?id=D");
                assertEquals("id=D", readResponse(is, -1));
            }
        } finally {
            file.delete();
        }
    }


    private File setUpSendfileContext(Tomcat tomcat, String suffix) throws IOException {
        Context root = tomcat.addContext("", TEMP_DIR);

        File file = generateFile(TEMP_DIR, suffix, LARGE_CONTENT_LENGTH);

        Tomcat.addServlet(root, "sendfile", new WritingServlet(file));
        root.addServletMappingDecoded("/sendfile", "sendfile");
        Tomcat.addServlet(root, "id", new IdServlet());
        root.addServletMappingDecoded("/id", "id");

        return file;
    }


    private static void writeRequests(OutputStream os, String... uris) throws IOException {
        StringBuilder requests = new StringBuilder();
        for (String uri : uris) {
            requests.append("GET ");
            requests.append(uri);
            requests.append(" HTTP/1.1\r\n");
            requests.append("Host: localhost\r\n");
            requests.append("\r\n");
        }
        // Write all the requests in one go so they are pipelined
        os.write(requests.toString().getBytes(StandardCharsets.ISO_8859_1));
        os.flush();
    }


    /*
     * Reads a single 200 response. If expectedFileLength is not negative the
     * body is expected to be that many 'X' characters (the generated file) and
     * null is returned. Otherwise the body is returned.
     */
    private static String readResponse(InputStream is, long expectedFileLength)
            throws IOException {
        String statusLine = readLine(is);
        assertNotNull("Connection closed before a response was received", statusLine);
        assertTrue(statusLine, statusLine.startsWith("HTTP/1.1 200"));

        long contentLength = -1;
        String header = readLine(is);
        while (header != null && header.length() > 0) {
            if (header.toLowerCase(Locale.ENGLISH).startsWith("content-length:")) {
                contentLength = Long.parseLong(header.substring(15).trim());
            }
            header = readLine(is);
        }
        assertTrue("No content-length header", contentLength > -1);

        if (expectedFileLength > -1) {
            assertEquals(expectedFileLength, contentLength);
            for (long i = 0; i < contentLength; i++) {
                int b = is.read();
                if (b != 'X') {
                    fail("Unexpected byte [" + b + "] at position [" + i + "]");
                }
            }
            return null;
        }

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (long i = 0; i < contentLength; i++) {
            int b = is.read();
            assertTrue("Connection closed while reading the response body", b > -1);
            body.write(b);
        }
        return new String(body.toByteArray(), StandardCharsets.ISO_8859_1);
    }


    private static String readLine(InputStream is) throws IOException {
        StringBuilder line = new StringBuilder();
        int b = is.read();
        if (b == -1) {
            return null;
        }
        while (b != -1 && b != '\n') {
            if (b != '\r') {
                line.append((char) b);
            }
            b = is.read();
        }
        return line.toString();
    }


    public File generateFile(String dir, String suffix, int size) throws IOException {
        String name = "testSendFile-" + System.currentTimeMillis() + suffix + ".txt";
        File f = new File(dir, name);
        try (FileWriter fw = new FileWriter(f, false); BufferedWriter w = new BufferedWriter(fw);) {
            int defSize = 8192;
            while (size > 0) {
                int bytes = Math.min(size, defSize);
                char[] b = new char[bytes];
                Arrays.fill(b, 'X');
                w.write(b);
                size = size - bytes;
            }
            w.flush();
        }
        System.out.println("Created file:" + f.getAbsolutePath() + " with " + f.length()
                + " bytes.");
        return f;

    }


    private static class WritingServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final File f;

        public WritingServlet(File f) {
            this.f = f;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            resp.setContentType("'application/octet-stream");
            resp.setCharacterEncoding("ISO-8859-1");
            resp.setContentLengthLong(f.length());
            if (Boolean.TRUE.equals(req.getAttribute(Globals.SENDFILE_SUPPORTED_ATTR))) {
                req.setAttribute(Globals.SENDFILE_FILENAME_ATTR, f.getAbsolutePath());
                req.setAttribute(Globals.SENDFILE_FILE_START_ATTR, new Long(0));
                req.setAttribute(Globals.SENDFILE_FILE_END_ATTR, new Long(f.length()));
            } else {
                byte[] c = new byte[8192];
                try (BufferedInputStream in = new BufferedInputStream(
                        new FileInputStream(f))) {
                    int len = 0;
                    int written = 0;
                    long start = System.currentTimeMillis();
                    do {
                        len = in.read(c);
                        if (len>0) {
                            resp.getOutputStream().write(c,0,len);
                            written += len;
                        }
                    } while (len > 0);
                    System.out.println("Server Wrote "+written + " bytes in "+(System.currentTimeMillis()-start)+" ms.");
                }
            }
        }
    }


    @Test
    public void testBug60409() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", TEMP_DIR);
        File file = generateFile(TEMP_DIR, "", EXPECTED_CONTENT_LENGTH);
        Tomcat.addServlet(ctx, "test", new Bug60409Servlet(file));
        ctx.addServletMappingDecoded("/", "test");

        tomcat.start();

        ByteChunk bc = new ByteChunk();
        getUrl("http://localhost:" + getPort() + "/test/?" + Globals.SENDFILE_SUPPORTED_ATTR
                + "=true", bc, null);

        CountDownLatch latch = new CountDownLatch(2);
        List<Throwable> exceptions = new ArrayList<>();
        new Thread(
                new RequestExecutor("http://localhost:" + getPort() + "/test/", latch, exceptions))
                        .start();
        new Thread(
                new RequestExecutor("http://localhost:" + getPort() + "/test/", latch, exceptions))
                        .start();

        latch.await(3000, TimeUnit.MILLISECONDS);

        if (exceptions.size() > 0) {
            fail();
        }
    }

    private static final class Bug60409Servlet extends HttpServlet {
        private static final long serialVersionUID = 1L;
        private final File file;

        Bug60409Servlet(File file) {
            this.file = file;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            if (Boolean.valueOf(req.getParameter(Globals.SENDFILE_SUPPORTED_ATTR))) {
                resp.setContentType("'application/octet-stream");
                resp.setCharacterEncoding("ISO-8859-1");
                resp.setContentLengthLong(file.length());
                req.setAttribute(Globals.SENDFILE_FILENAME_ATTR, file.getAbsolutePath());
                req.setAttribute(Globals.SENDFILE_FILE_START_ATTR, new Long(0));
                req.setAttribute(Globals.SENDFILE_FILE_END_ATTR, new Long(file.length()));
                file.delete();
            } else {
                byte[] c = new byte[1024];
                Random rd = new Random();
                rd.nextBytes(c);
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    e.printStackTrace();
                }
                resp.getOutputStream().write(c);
            }
        }

    }

    private static final class RequestExecutor implements Runnable {
        private final String url;
        private final CountDownLatch latch;
        private final List<Throwable> exceptions;

        RequestExecutor(String url, CountDownLatch latch, List<Throwable> exceptions) {
            this.url = url;
            this.latch = latch;
            this.exceptions = exceptions;
        }

        @Override
        public void run() {
            try {
                ByteChunk result = new ByteChunk();
                int rc = getUrl(url, result, null);
                assertEquals(HttpServletResponse.SC_OK, rc);
                assertEquals(1024, result.getLength());
            } catch (Throwable e) {
                e.printStackTrace();
                exceptions.add(e);
            } finally {
                latch.countDown();
            }
        }

    }


    private static class IdServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            byte[] body = ("id=" + req.getParameter("id")).getBytes(
                    StandardCharsets.ISO_8859_1);
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("ISO-8859-1");
            resp.setContentLength(body.length);
            resp.getOutputStream().write(body);
        }
    }

}
