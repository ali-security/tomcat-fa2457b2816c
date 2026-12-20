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
package org.apache.tomcat.util.net;

import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;

/**
 * The NIO and NIO2 connectors re-use the channel objects for new connections.
 * Once a connection has been closed, the socket wrapper associated with that
 * connection must continue to report that it is closed even after the channel
 * has been re-used for a new connection. Otherwise a stale event (such as an
 * async timeout) for the old connection could be processed against the new
 * connection and a response could be sent to the wrong client.
 */
public class TestSocketWrapperClosedTracking {

    @Test
    public void testNioClosedWrapperAfterChannelReuse() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setHandler(new TesterHandler<NioChannel>());
        NioEndpoint.Poller poller = endpoint.new Poller();

        SocketChannel first = SocketChannel.open();
        SocketChannel second = SocketChannel.open();
        try {
            NioChannel channel = new NioChannel(first, new SocketBufferHandler(1024, 1024, false));
            NioEndpoint.NioSocketWrapper oldWrapper =
                    new NioEndpoint.NioSocketWrapper(channel, endpoint);
            first.configureBlocking(false);
            SelectionKey key = first.register(poller.getSelector(), SelectionKey.OP_READ, oldWrapper);
            Assert.assertFalse(oldWrapper.isClosed());

            // The first connection is closed
            poller.cancelledKey(key);
            Assert.assertTrue(oldWrapper.isClosed());

            // The channel is re-used for a new connection
            channel.setIOChannel(second);
            channel.reset();
            NioEndpoint.NioSocketWrapper newWrapper =
                    new NioEndpoint.NioSocketWrapper(channel, endpoint);
            Assert.assertFalse(newWrapper.isClosed());

            // The wrapper for the first connection must still be closed
            Assert.assertTrue(oldWrapper.isClosed());
            assertStaleEventIgnored(oldWrapper);
        } finally {
            poller.getSelector().close();
            second.close();
            first.close();
        }
    }


    @Test
    public void testNio2ClosedWrapperAfterChannelReuse() throws Exception {
        Nio2Endpoint endpoint = new Nio2Endpoint();
        endpoint.setHandler(new TesterHandler<Nio2Channel>());

        AsynchronousSocketChannel first = AsynchronousSocketChannel.open();
        AsynchronousSocketChannel second = AsynchronousSocketChannel.open();
        try {
            Nio2Channel channel = new Nio2Channel(new SocketBufferHandler(1024, 1024, false));
            Nio2Endpoint.Nio2SocketWrapper oldWrapper =
                    new Nio2Endpoint.Nio2SocketWrapper(channel, endpoint);
            channel.reset(first, oldWrapper);
            Assert.assertFalse(oldWrapper.isClosed());

            // The first connection is closed
            endpoint.closeSocket(oldWrapper);
            Assert.assertTrue(oldWrapper.isClosed());

            // The channel is re-used for a new connection
            Nio2Endpoint.Nio2SocketWrapper newWrapper =
                    new Nio2Endpoint.Nio2SocketWrapper(channel, endpoint);
            channel.reset(second, newWrapper);
            Assert.assertFalse(newWrapper.isClosed());

            // The wrapper for the first connection must still be closed
            Assert.assertTrue(oldWrapper.isClosed());
            assertStaleEventIgnored(oldWrapper);
        } finally {
            second.close();
            first.close();
        }
    }


    private static <S> void assertStaleEventIgnored(SocketWrapperBase<S> wrapper) {
        final AtomicBoolean processed = new AtomicBoolean(false);
        SocketProcessorBase<S> processor = new SocketProcessorBase<S>(wrapper, SocketEvent.TIMEOUT) {
            @Override
            protected void doRun() {
                processed.set(true);
            }
        };
        processor.run();
        Assert.assertFalse("Stale event processed for a closed connection", processed.get());
    }


    private static class TesterHandler<S> implements AbstractEndpoint.Handler<S> {

        @Override
        public SocketState process(SocketWrapperBase<S> socket, SocketEvent status) {
            return SocketState.CLOSED;
        }

        @Override
        public Object getGlobal() {
            return null;
        }

        @Override
        public Set<S> getOpenSockets() {
            return Collections.emptySet();
        }

        @Override
        public void release(SocketWrapperBase<S> socketWrapper) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public void recycle() {
            // NO-OP
        }
    }
}
