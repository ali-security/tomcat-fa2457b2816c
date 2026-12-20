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
package org.apache.tomcat.util.net;

import java.lang.management.LockInfo;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.lang.reflect.Field;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.AprEndpoint.AprSocketWrapper;

/**
 * Regression tests for CVE-2025-52434. Closing an APR socket wrapper must not
 * be able to run concurrently with the native calls made by the populate*
 * methods (getRemoteAddr(), getLocalName(), etc.) as that can crash the JVM.
 * Both are now serialised on the socket wrapper's monitor, the same lock that
 * socket processing (SocketProcessorBase) and HTTP/2 writes hold while they
 * use the native socket.
 * <p>
 * These tests do not require the native library. The wrapper is never given a
 * real socket, close() only queues the socket on a (never started) poller's
 * close list and the tests are arranged so that, with the fix in place, the
 * native methods are never reached.
 */
public class TestAprSocketWrapperLock {

    private static final long BLOCKED_WAIT_MILLIS = 500;
    private static final long COMPLETE_WAIT_SECONDS = 10;


    @Test
    public void testCloseWaitsForSocketLock() throws Exception {
        final TesterAprSocketWrapper wrapper = new TesterAprSocketWrapper();

        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();

        // Simulate a processing thread that holds the socket wrapper's monitor
        // while it is using the native socket (e.g. SocketProcessorBase.run()).
        Thread closer;
        synchronized (wrapper) {
            closer = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        wrapper.close();
                    } catch (Throwable t) {
                        failure.set(t);
                    } finally {
                        done.countDown();
                    }
                }
            }, "AprSocketWrapper-closer");
            closer.setDaemon(true);
            closer.start();

            // close() must block until the lock is released
            assertBlockedOnLock("close()", wrapper, closer, done);
            Assert.assertNull(failure.get());
            Assert.assertFalse(wrapper.isClosed());
            Assert.assertFalse(wrapper.isCloseQueued());
        }

        Assert.assertTrue(done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        closer.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));
        Assert.assertNull(failure.get());
        Assert.assertTrue(wrapper.isClosed());
        Assert.assertTrue(wrapper.isCloseQueued());
    }


    @Test
    public void testPopulateRemoteAddrWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getRemoteAddr();
            }
        });
    }


    @Test
    public void testPopulateRemoteHostWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getRemoteHost();
            }
        });
    }


    @Test
    public void testPopulateRemotePortWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return Integer.valueOf(wrapper.getRemotePort());
            }
        });
    }


    @Test
    public void testPopulateLocalNameWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getLocalName();
            }
        });
    }


    @Test
    public void testPopulateLocalAddrWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getLocalAddr();
            }
        });
    }


    @Test
    public void testPopulateLocalPortWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return Integer.valueOf(wrapper.getLocalPort());
            }
        });
    }


    /*
     * A connection is being closed (the closing thread holds the socket lock)
     * while another thread asks for one of the remote/local address values.
     * The other thread must wait for the close to complete and must then see
     * the socket as closed rather than passing the (now freed) native socket
     * to the native library.
     */
    private void doTestPopulateWaitsForClose(final Populate populate) throws Exception {
        final TesterAprSocketWrapper wrapper = new TesterAprSocketWrapper();

        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        final AtomicReference<Object> result = new AtomicReference<>();

        Thread reader;
        synchronized (wrapper) {
            reader = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        result.set(populate.populate(wrapper));
                    } catch (Throwable t) {
                        failure.set(t);
                    } finally {
                        done.countDown();
                    }
                }
            }, "AprSocketWrapper-reader");
            reader.setDaemon(true);
            reader.start();

            // The populate* method must block while the socket lock is held
            // and must not have reached the native socket.
            assertBlockedOnLock("populate method", wrapper, reader, done);
            Assert.assertNull(failure.get());

            // Close the socket while still holding the lock
            wrapper.close();
            Assert.assertTrue(wrapper.isClosed());
            Assert.assertTrue(wrapper.isCloseQueued());
        }

        Assert.assertTrue(done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        reader.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));
        // The socket was closed before the populate* method could use it so
        // the native socket must not have been used.
        Throwable t = failure.get();
        if (t != null) {
            Assert.fail("populate method used a closed socket: " + t);
        }
        Object value = result.get();
        if (value instanceof Integer) {
            Assert.assertEquals(-1, ((Integer) value).intValue());
        } else {
            Assert.assertNull(value);
        }
    }


    private static void assertBlockedOnLock(String operation, Object monitor, Thread thread,
            CountDownLatch done) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(COMPLETE_WAIT_SECONDS);
        while (!isBlockedOn(thread, monitor) && done.getCount() > 0 &&
                System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        Assert.assertTrue(operation + " did not wait for the socket lock",
                isBlockedOn(thread, monitor));
        // ... and remains blocked until the lock is released
        Assert.assertFalse(operation + " did not wait for the socket lock",
                done.await(BLOCKED_WAIT_MILLIS, TimeUnit.MILLISECONDS));
        Assert.assertTrue(isBlockedOn(thread, monitor));
    }


    private static boolean isBlockedOn(Thread thread, Object monitor) {
        if (thread.getState() != Thread.State.BLOCKED) {
            return false;
        }
        ThreadInfo info = ManagementFactory.getThreadMXBean().getThreadInfo(thread.getId());
        if (info == null) {
            return false;
        }
        LockInfo lockInfo = info.getLockInfo();
        return lockInfo != null &&
                lockInfo.getIdentityHashCode() == System.identityHashCode(monitor) &&
                lockInfo.getClassName().equals(monitor.getClass().getName());
    }


    private interface Populate {
        Object populate(AprSocketWrapper wrapper);
    }


    /*
     * An APR socket wrapper that never touches the native library when it is
     * closed. There is no real socket behind it and the endpoint's poller is
     * never started, so close() only queues the socket on the poller's close
     * list.
     */
    private static class TesterAprSocketWrapper extends AprSocketWrapper {

        private final AprEndpoint.SocketList closeList;

        TesterAprSocketWrapper() throws Exception {
            this(createEndpoint());
        }

        private TesterAprSocketWrapper(AprEndpoint endpoint) throws Exception {
            super(Long.valueOf(1), endpoint);
            Field f = AprEndpoint.Poller.class.getDeclaredField("closeList");
            f.setAccessible(true);
            closeList = (AprEndpoint.SocketList) f.get(endpoint.getPoller());
        }

        boolean isCloseQueued() {
            return closeList.size() > 0;
        }

        private static AprEndpoint createEndpoint() throws Exception {
            AprEndpoint endpoint = new AprEndpoint();
            AprEndpoint.Poller poller = endpoint.new Poller();
            Field f = AprEndpoint.Poller.class.getDeclaredField("closeList");
            f.setAccessible(true);
            f.set(poller, new AprEndpoint.SocketList(16));
            endpoint.poller = poller;
            return endpoint;
        }
    }
}
