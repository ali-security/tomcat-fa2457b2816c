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
package org.apache.coyote;

import java.io.IOException;

import org.junit.Assert;
import org.junit.Test;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * An async timeout is calculated on one thread and dispatched to another. If
 * the async request completes and the processor is re-used for a new async
 * request before the timeout is processed, the stale timeout must not be
 * applied to the new request (otherwise the response may be sent to the wrong
 * client).
 */
public class TestAsyncTimeoutGeneration {

    @Test
    public void testStaleTimeoutIsIgnored() {
        TesterProcessor processor = new TesterProcessor();

        // First async request
        processor.action(ActionCode.ASYNC_START, new TesterAsyncContextCallback());
        Assert.assertTrue(processor.isAsync());

        // Container triggers the async timeout for the first request
        processor.timeoutAsync(-1);
        Assert.assertTrue(processor.checkAsyncTimeoutGeneration());

        // Before the timeout is processed, the first request completes and the
        // processor is re-used for a second async request
        processor.recycle();
        processor.action(ActionCode.ASYNC_START, new TesterAsyncContextCallback());
        Assert.assertTrue(processor.isAsync());

        // The timeout belongs to the first request and must be ignored
        Assert.assertFalse(processor.checkAsyncTimeoutGeneration());

        // A timeout for the second request is valid
        processor.timeoutAsync(-1);
        Assert.assertTrue(processor.checkAsyncTimeoutGeneration());

        // Both timeouts were dispatched to the socket wrapper
        Assert.assertEquals(2, processor.wrapper.timeoutCount);
    }


    private static class TesterAsyncContextCallback implements AsyncContextCallback {

        @Override
        public void fireOnComplete() {
            // NO-OP
        }
    }


    private static class TesterProcessor extends AbstractProcessor {

        private static final Log log = LogFactory.getLog(TesterProcessor.class);

        final TesterSocketWrapper wrapper = new TesterSocketWrapper();

        TesterProcessor() {
            super(null);
            setSocketWrapper(wrapper);
        }

        @Override
        protected void executeDispatches(SocketWrapperBase<?> wrapper) {
            // NO-OP
        }

        @Override
        protected void prepareResponse() throws IOException {
            // NO-OP
        }

        @Override
        protected void finishResponse() throws IOException {
            // NO-OP
        }

        @Override
        protected void ack() {
            // NO-OP
        }

        @Override
        protected void flush() throws IOException {
            // NO-OP
        }

        @Override
        protected int available(boolean doRead) {
            return 0;
        }

        @Override
        protected void setRequestBody(ByteChunk body) {
            // NO-OP
        }

        @Override
        protected void setSwallowResponse() {
            // NO-OP
        }

        @Override
        protected void disableSwallowRequest() {
            // NO-OP
        }

        @Override
        protected boolean isRequestBodyFullyRead() {
            return true;
        }

        @Override
        protected void registerReadInterest() {
            // NO-OP
        }

        @Override
        protected boolean isReady() {
            return true;
        }

        @Override
        protected boolean flushBufferedWrite() throws IOException {
            return false;
        }

        @Override
        protected SocketState dispatchEndRequest() {
            return SocketState.CLOSED;
        }

        @Override
        protected SocketState service(SocketWrapperBase<?> socketWrapper) throws IOException {
            return SocketState.CLOSED;
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        public void pause() {
            // NO-OP
        }
    }


    private static class TesterSocketWrapper extends SocketWrapperBase<Object> {

        int timeoutCount = 0;

        TesterSocketWrapper() {
            super(new Object(), null);
        }

        @Override
        public void processSocket(SocketEvent socketStatus, boolean dispatch) {
            if (socketStatus == SocketEvent.TIMEOUT) {
                timeoutCount++;
            }
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return 0;
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return false;
        }

        @Override
        public void close() throws IOException {
            // NO-OP
        }

        @Override
        public boolean isClosed() {
            return false;
        }

        @Override
        protected void doWrite(boolean block) throws IOException {
            // NO-OP
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return SendfileState.DONE;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }
    }
}
