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

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.coyote.Adapter;
import org.apache.coyote.Request;
import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;

/**
 * Tests for the counting of active (remote) HTTP/2 streams (CVE-2024-34750).
 * <p>
 * A stream must be added to, and removed from, the count of active streams no
 * more than once and must be removed once it is no longer active. The count is
 * used to enforce the maximum number of concurrent streams permitted for a
 * connection. If the count drifts upwards (e.g. streams reset while active are
 * never removed from the count) new streams are refused even though there are
 * no active streams. If the count drifts downwards (e.g. a stream is removed
 * from the count more than once) a client is able to open more concurrent
 * streams than the configured limit.
 */
public class TestHttp2ActiveStreamCount extends Http2TestBase {

    private static final AtomicReference<Http2UpgradeHandler> HANDLER = new AtomicReference<>();


    /*
     * A stream that is reset by the client while it is still active must be
     * removed from the count of active streams by the reset. When the response
     * for that stream subsequently completes, the end of stream processing must
     * not remove the same stream from the count a second time.
     */
    @Test
    public void testClientResetRemovesStreamFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);

        // Client sends HEADERS with the end of stream flag set
        receiveHeaders(handler, 3);
        handler.receiveEndOfStream(3);
        Stream stream = handler.getStream(3, true);
        // Stream is half closed (remote) so it is still active
        Assert.assertTrue(stream.isActive());
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());

        // Client resets the stream while the response is still being written
        handler.reset(3, Http2Error.CANCEL.getCode());
        Assert.assertFalse(stream.isActive());
        Assert.assertEquals("Stream reset by the client not removed from the active stream count",
                0, handler.activeRemoteStreamCount.get());

        // The (aborted) response then completes. This is what writeBody() does
        // once the end of stream has been sent for a stream that is no longer
        // active.
        stream.sentEndOfStream();
        Assert.assertFalse(stream.isActive());
        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());

        // Any further attempts must also be NO-OPs
        handler.receiveEndOfStream(3);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream must only be added to the active stream count once no matter how
     * many HEADERS frames (request headers followed by trailer fields) it
     * receives.
     */
    @Test
    public void testTrailerHeadersDoNotAddStreamToActiveCountTwice() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);

        // Request headers without the end of stream flag
        receiveHeaders(handler, 3);
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());

        // Trailer fields with the end of stream flag
        receiveHeaders(handler, 3);
        Assert.assertEquals("Stream added to the active stream count more than once",
                1, handler.activeRemoteStreamCount.get());
        handler.receiveEndOfStream(3);
        Stream stream = handler.getStream(3, true);
        Assert.assertTrue(stream.isActive());

        // Client resets the stream. It is no longer active.
        handler.reset(3, Http2Error.CANCEL.getCode());
        Assert.assertFalse(stream.isActive());
        Assert.assertEquals("Unexpected count of active streams",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream that is created by a PRIORITY frame (and is therefore idle) must
     * be added to the count of active streams when it is subsequently opened by
     * a HEADERS frame.
     */
    @Test
    public void testStreamCreatedByPriorityFrameAddedToActiveCount() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);

        // PRIORITY frame creates the stream in the idle state
        handler.reprioritise(3, 0, false, 16);
        Assert.assertFalse(handler.getStream(3, true).isActive());
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());

        // HEADERS frame opens the stream
        receiveHeaders(handler, 3);
        Assert.assertEquals("Stream created by a PRIORITY frame not added to the active stream count",
                1, handler.activeRemoteStreamCount.get());
        handler.receiveEndOfStream(3);

        // Client resets the stream. It is no longer active.
        handler.reset(3, Http2Error.CANCEL.getCode());
        Assert.assertEquals("Unexpected count of active streams",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream that was never added to the active stream count (e.g. a stream
     * created by a PRIORITY frame that never receives a HEADERS frame) must
     * never be removed from it.
     */
    @Test
    public void testStreamNotRemovedFromActiveCountIfNeverAdded() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);

        handler.reprioritise(3, 0, false, 16);
        Assert.assertFalse(handler.getStream(3, true).isActive());

        handler.receiveEndOfStream(3);
        Assert.assertEquals("Stream removed from the active stream count without being added",
                0, handler.activeRemoteStreamCount.get());
    }


    @Test
    public void testSentEndOfStreamRemovesStreamFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        stream.receivedStartOfHeaders();
        stream.incrementActiveRemoteStreamCount();
        stream.receivedEndOfStream();
        Assert.assertTrue(stream.isActive());
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());

        handler.sentEndOfStream(stream);
        Assert.assertFalse(stream.isActive());
        Assert.assertEquals("Stream not removed from the active stream count once complete",
                0, handler.activeRemoteStreamCount.get());

        handler.sentEndOfStream(stream);
        handler.decrementActiveRemoteStreamCount(null);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. A stream that is reset by the client while the response
     * is still being written must be removed from the count of active streams
     * by the reset. Otherwise, the reset stream (which never completes its
     * response) permanently consumes one of the concurrent streams permitted
     * for the connection. The subsequent abort of the response must not remove
     * the same stream from that count a second time.
     */
    @Test
    public void testClientResetWhileActiveReturnsActiveStreamCountToZero() throws Exception {
        enableTesterHttp2(200);
        Http2UpgradeHandler handler = startAndConnect(200);

        // Make sure the connection flow control window does not limit the
        // response below. The large response will then be limited by the
        // stream flow control window.
        sendWindowUpdate(0, 1024 * 1024);

        // A response that is larger than the stream flow control window so the
        // server is still writing it when the reset arrives.
        sendLargeGetRequest(3);
        // Read the response headers. The stream is now active on the server.
        parser.readFrame(true);
        Assert.assertTrue(output.getTrace(), output.getTrace().startsWith("3-HeadersStart\n"));
        awaitActiveStreamCount(handler, 1);

        sendRst(3, Http2Error.CANCEL.getCode());

        // The reset removes the stream from the count of active streams
        awaitActiveStreamCount(handler, 0);

        // Allow the server to finish processing (aborting) the reset stream.
        // The count must remain at zero rather than dropping below it.
        Thread.sleep(1000);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. A stream that is reset by the server while it is active
     * (here because of an invalid WINDOW_UPDATE frame) must be removed from the
     * count of active streams by the reset.
     */
    @Test
    public void testServerResetWhileActiveReturnsActiveStreamCountToZero() throws Exception {
        enableTesterHttp2(1);
        Http2UpgradeHandler handler = startAndConnect(1);

        // Stream 3. The client does not end the stream so, once the response
        // has been sent, the stream is half-closed (local) and remains active.
        // The response is read in full before the reset is triggered so no
        // application code is processing the stream when the server resets
        // it. (A request body read by the application when the reset arrives
        // fails with an I/O error that this version treats as fatal to the
        // connection.)
        byte[] frameHeader3 = new byte[9];
        ByteBuffer headersPayload3 = ByteBuffer.allocate(128);
        buildSimpleGetRequest(frameHeader3, headersPayload3, null, 3);
        // Clear the end of stream flag (0x01)
        frameHeader3[4] = (byte) (frameHeader3[4] & ~0x01);
        writeFrame(frameHeader3, headersPayload3);
        readFramesUntil("3-EndOfStream\n", "3-RST-");
        awaitActiveStreamCount(handler, 1);

        // A zero increment WINDOW_UPDATE is a stream error
        sendWindowUpdate(3, 0);
        readFramesUntil("3-RST-[" + Http2Error.PROTOCOL_ERROR.getCode() + "]\n", null);

        awaitActiveStreamCount(handler, 0);

        // There are no active streams so a new stream must not be refused
        sendSimpleGetRequest(5);
        readFramesUntil("5-EndOfStream\n", "5-RST-");

        // Allow the server to finish processing the reset stream. The count
        // must remain at zero rather than dropping below it.
        Thread.sleep(1000);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. A stream that is refused because it would exceed the
     * maximum number of concurrent streams is removed from the count of active
     * streams when it is refused. The server then resets that stream and that
     * must not remove the stream from the count a second time. If it did, the
     * client would be able to open more concurrent streams than the configured
     * limit.
     */
    @Test
    public void testRefusedStreamDoesNotBypassConcurrentStreamLimit() throws Exception {
        enableTesterHttp2(1);
        Http2UpgradeHandler handler = startAndConnect(1);

        // Stream 3. The request body is not sent so the stream remains active.
        byte[] headersFrameHeader3 = new byte[9];
        ByteBuffer headersPayload3 = ByteBuffer.allocate(128);
        byte[] dataFrameHeader3 = new byte[9];
        ByteBuffer dataPayload3 = ByteBuffer.allocate(128);
        buildPostRequest(headersFrameHeader3, headersPayload3, false, dataFrameHeader3,
                dataPayload3, null, 3);
        writeFrame(headersFrameHeader3, headersPayload3);
        awaitActiveStreamCount(handler, 1);

        // Stream 5. Exceeds the concurrent stream limit and is refused.
        sendSimpleGetRequest(5);
        parser.readFrame(true);
        Assert.assertEquals("5-RST-[" + Http2Error.REFUSED_STREAM.getCode() + "]\n",
                output.getTrace());
        output.clearTrace();

        // Stream 3 is still active so a new stream must still be refused
        sendSimpleGetRequest(7);
        parser.readFrame(true);
        Assert.assertEquals("Maximum concurrent streams limit bypassed",
                "7-RST-[" + Http2Error.REFUSED_STREAM.getCode() + "]\n", output.getTrace());
        output.clearTrace();
        Assert.assertEquals("Unexpected count of active streams",
                1, handler.activeRemoteStreamCount.get());

        // Complete stream 3
        writeFrame(dataFrameHeader3, dataPayload3);
        readFramesUntil("3-EndOfStream\n", null);

        awaitActiveStreamCount(handler, 0);
    }


    @Test
    public void testActiveStreamCountExcessiveHeadersMaxConcurrentStreams() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(1);
        http2Protocol.setMaxHeaderCount(10);
        Http2UpgradeHandler handler = startAndConnect(1);

        sendExcessiveHeadersRequest(3);
        awaitActiveStreamCount(handler, 0);

        byte[] headersFrameHeader5 = new byte[9];
        ByteBuffer headersPayload5 = ByteBuffer.allocate(128);
        byte[] dataFrameHeader5 = new byte[9];
        ByteBuffer dataPayload5 = ByteBuffer.allocate(128);
        buildPostRequest(headersFrameHeader5, headersPayload5, false, dataFrameHeader5,
                dataPayload5, null, 5);
        writeFrame(headersFrameHeader5, headersPayload5);
        awaitActiveStreamCount(handler, 1);

        sendSimpleGetRequest(7);
        parser.readFrame(true);
        Assert.assertEquals("Maximum concurrent streams limit bypassed",
                "7-RST-[" + Http2Error.REFUSED_STREAM.getCode() + "]\n", output.getTrace());
        output.clearTrace();
        Assert.assertEquals("Unexpected count of active streams",
                1, handler.activeRemoteStreamCount.get());

        writeFrame(dataFrameHeader5, dataPayload5);
        readFramesUntil("5-EndOfStream\n", null);

        awaitActiveStreamCount(handler, 0);
    }


    @Test
    public void testActiveStreamCountExcessiveHeadersKeepAliveTimeout() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(200);
        http2Protocol.setMaxHeaderCount(10);
        Http2UpgradeHandler handler = startAndConnect(200);

        sendExcessiveHeadersRequest(3);
        awaitActiveStreamCount(handler, 0);

        boolean closed = false;
        long timeout = http2Protocol.getKeepAliveTimeout() * 3;
        long start = System.currentTimeMillis();
        try {
            while (System.currentTimeMillis() - start < timeout) {
                parser.readFrame(true);
            }
        } catch (IOException ioe) {
            closed = !(ioe instanceof SocketTimeoutException);
        }
        Assert.assertTrue("Idle connection not closed by the keep-alive timeout", closed);
    }


    private void sendExcessiveHeadersRequest(int streamId) throws Exception {
        List<Header> headers = new ArrayList<>();
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "http"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header(":authority", "localhost:" + getPort()));
        for (int i = 0; i < 20; i++) {
            headers.add(new Header("x-tomcattest-" + i, "value"));
        }
        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(1024);
        buildGetRequest(frameHeader, headersPayload, null, headers, streamId);
        writeFrame(frameHeader, headersPayload);

        parser.readFrame(true);
        Assert.assertEquals(streamId + "-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n",
                output.getTrace());
        output.clearTrace();
    }


    /*
     * The stream is added to the count of active streams once the complete
     * header block has been received (headersEnd()) rather than when the
     * header block starts (CVE-2020-13943). headersEnd() needs a connection to
     * process the stream so these unit tests start the header block and then
     * count the stream as active as headersEnd() would.
     */
    private static void receiveHeaders(Http2UpgradeHandler handler, int streamId)
            throws Exception {
        handler.headersStart(streamId);
        handler.getStream(streamId, true).incrementActiveRemoteStreamCount();
    }


    private Http2UpgradeHandler startAndConnect(long maxConcurrentStreams) throws Exception {
        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();

        // validateHttp2InitialResponse() - modified to allow for the configured
        // maximum number of concurrent streams
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);

        Assert.assertEquals("0-Settings-[3]-[" + maxConcurrentStreams + "]\n" +
                "0-Settings-End\n" +
                "0-Settings-Ack\n" +
                "0-Ping-[0,0,0,0,0,0,0,1]\n" +
                getSimpleResponseTrace(1)
                , output.getTrace());
        output.clearTrace();

        Http2UpgradeHandler handler = HANDLER.get();
        Assert.assertNotNull("Failed to obtain the connection's upgrade handler", handler);
        // The stream created for the upgrade request has completed
        awaitActiveStreamCount(handler, 0);
        return handler;
    }


    /*
     * Read frames until the expected frame is seen. The number of frames read
     * is bounded so a missing frame triggers a test failure rather than a
     * hang. Frames for other streams (e.g. a stream that has been reset) may be
     * interleaved with the expected frame so they are ignored. If the
     * unexpected frame is seen, the test fails.
     */
    private void readFramesUntil(String expected, String unexpected) throws Exception {
        for (int i = 0; i < 50 && !output.getTrace().contains(expected) &&
                (unexpected == null || !output.getTrace().contains(unexpected)); i++) {
            parser.readFrame(true);
        }
        String trace = output.getTrace();
        if (unexpected != null) {
            Assert.assertFalse(trace, trace.contains(unexpected));
        }
        Assert.assertTrue(trace, trace.contains(expected));
        output.clearTrace();
    }


    /*
     * The count of active streams is updated by the thread processing the
     * stream which is not the thread running this test so allow a little time
     * for the expected value to be reached.
     */
    private static void awaitActiveStreamCount(Http2UpgradeHandler handler, int expected)
            throws InterruptedException {
        int count = handler.activeRemoteStreamCount.get();
        long endTime = System.currentTimeMillis() + 10000;
        while (count != expected && System.currentTimeMillis() < endTime) {
            Thread.sleep(20);
            count = handler.activeRemoteStreamCount.get();
        }
        Assert.assertEquals("Unexpected count of active streams", expected, count);
    }


    /*
     * As per Http2TestBase.enableHttp2(long) but using an upgrade protocol that
     * exposes the Http2UpgradeHandler created for the connection.
     */
    private Http2Protocol enableTesterHttp2(long maxConcurrentStreams) {
        HANDLER.set(null);
        Connector connector = getTomcatInstance().getConnector();
        Http2Protocol http2Protocol = new TesterHttp2Protocol();
        // Short timeouts for now. May need to increase these for CI systems.
        http2Protocol.setReadTimeout(2000);
        http2Protocol.setKeepAliveTimeout(5000);
        http2Protocol.setWriteTimeout(2000);
        http2Protocol.setMaxConcurrentStreams(maxConcurrentStreams);
        connector.addUpgradeProtocol(http2Protocol);
        return http2Protocol;
    }


    private static class TesterHttp2Protocol extends Http2Protocol {

        @Override
        public InternalHttpUpgradeHandler getInternalUpgradeHandler(Adapter adapter,
                Request coyoteRequest) {
            InternalHttpUpgradeHandler result =
                    super.getInternalUpgradeHandler(adapter, coyoteRequest);
            HANDLER.set((Http2UpgradeHandler) result);
            return result;
        }
    }
}
