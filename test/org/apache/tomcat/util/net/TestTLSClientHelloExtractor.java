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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

/**
 * Tests the SNI host name extracted from the TLS client hello. The SSLHostConfig
 * used for the TLS handshake is selected with that host name so it has to be
 * consistent with the strict SNI check of the protocol host name.
 */
public class TestTLSClientHelloExtractor {

    @Test
    public void testSniHostName() {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(createClientHello("localhost"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("localhost", extractor.getSNIValue());
    }


    @Test
    public void testSniHostNameIsLowerCase() {
        // Host names are not case sensitive. A client must not be able to avoid
        // the SSLHostConfig of a host by changing the case of the SNI host name
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(createClientHello("LocalHost"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("localhost", extractor.getSNIValue());
    }


    @Test(expected=IllegalArgumentException.class)
    public void testSniHostNameTrailingPeriod() {
        // Not valid as per RFC 6066
        new TLSClientHelloExtractor(createClientHello("localhost."));
    }


    @Test
    public void testNoSni() {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(createClientHello(null));
        Assert.assertEquals(ExtractorResult.NOT_PRESENT, extractor.getResult());
    }


    /*
     * Builds a minimal TLS 1.2 client hello with an optional server_name
     * extension. The returned buffer is in write mode as it would be after
     * reading the client hello from the network.
     */
    private static ByteBuffer createClientHello(String sniHostName) {
        ByteBuffer extensions = ByteBuffer.allocate(512);
        if (sniHostName != null) {
            byte[] name = sniHostName.getBytes(StandardCharsets.US_ASCII);
            // Extension type 0 - server_name
            extensions.putShort((short) 0);
            // Extension data length
            extensions.putShort((short) (name.length + 5));
            // Server name list length
            extensions.putShort((short) (name.length + 3));
            // Name type 0 - host_name
            extensions.put((byte) 0);
            extensions.putShort((short) name.length);
            extensions.put(name);
        }
        extensions.flip();

        ByteBuffer body = ByteBuffer.allocate(1024);
        // Protocol version TLS 1.2
        body.put((byte) 3);
        body.put((byte) 3);
        // Random
        body.put(new byte[32]);
        // Session ID
        body.put((byte) 0);
        // Cipher suites - TLS_RSA_WITH_AES_128_CBC_SHA
        body.putShort((short) 2);
        body.putShort((short) 0x002f);
        // Compression methods - null
        body.put((byte) 1);
        body.put((byte) 0);
        // Extensions
        body.putShort((short) extensions.remaining());
        body.put(extensions);
        body.flip();

        ByteBuffer result = ByteBuffer.allocate(2048);
        // TLS record header - handshake, TLS 1.0, length
        result.put((byte) 22);
        result.put((byte) 3);
        result.put((byte) 1);
        result.putShort((short) (body.remaining() + 4));
        // Handshake header - client hello, length
        result.put((byte) 1);
        result.put((byte) 0);
        result.putShort((short) body.remaining());
        result.put(body);
        return result;
    }
}
