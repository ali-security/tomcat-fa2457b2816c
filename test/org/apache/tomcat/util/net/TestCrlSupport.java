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

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.core.StandardServer;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.codec.binary.Base64;

/**
 * Tests that a CRL configured on a connector is applied consistently by every
 * TLS implementation, regardless of whether the server certificate is provided
 * via a key store or via PEM files.
 * <p>
 * The OpenSSL based implementation used to configure the CRL only when the
 * server certificate and key were supplied as PEM files, so with a key store
 * the CRL was silently dropped and a revoked client certificate could be
 * accepted.
 * <p>
 * The certificates and CRL used here are issued by a dedicated test CA, see
 * keystore-info.txt.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final String SSL_DIR = "test/org/apache/tomcat/util/net/";
    private static final String LOCALHOST_JKS = SSL_DIR + "localhost.jks";
    private static final String LOCALHOST_CERT_PEM = SSL_DIR + "localhost-cert.pem";
    private static final String LOCALHOST_KEY_PEM = SSL_DIR + "localhost-key.pem";
    private static final String CRL_CA_CERT_PEM = SSL_DIR + "crl-ca-cert.pem";
    private static final String CRL_PEM = SSL_DIR + "crl-ca-crl.pem";
    private static final String CLIENT_VALID_PEM = SSL_DIR + "user-crl-valid.pem";
    private static final String CLIENT_REVOKED_PEM = SSL_DIR + "user-crl-revoked.pem";
    private static final String JKS_PASS = "changeit";

    private static final String JSSE_IMPLEMENTATION =
            "org.apache.tomcat.util.net.jsse.JSSEImplementation";
    private static final String OPENSSL_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.OpenSSLImplementation";

    private static final String INVALID_CRL =
            "-----BEGIN X509 CRL-----\n" + "bm90LWEtdmFsaWQtQ1JM\n" + "-----END X509 CRL-----\n";

    private static final String KEYSTORE = "KEYSTORE";
    private static final String PEM = "PEM";

    @Parameters(name = "{0} with OpenSSL trust {2}, server certificate from {4}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (String storeType : new String[] { KEYSTORE, PEM }) {
            parameterSets.add(new Object[] {
                    "JSSE", Boolean.FALSE, Boolean.FALSE, JSSE_IMPLEMENTATION, storeType });
        }
        /*
         * With a server certificate from a key store the OpenSSL implementation
         * of this version obtains the trusted client certificate issuers from
         * the JSSE trust store. With PEM files the trusted issuers are provided
         * to OpenSSL via caCertificateFile.
         */
        parameterSets.add(new Object[] {
                "OpenSSL", Boolean.TRUE, Boolean.FALSE, OPENSSL_IMPLEMENTATION, KEYSTORE });
        /*
         * OpenSSL with PEM files and only a JSSE trust store is not a supported
         * combination in this version: without caCertificateFile the TLS
         * handshake fails even for a valid client certificate.
         */
        parameterSets.add(new Object[] {
                "OpenSSL", Boolean.TRUE, Boolean.TRUE, OPENSSL_IMPLEMENTATION, PEM });
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;

    @Parameter(4)
    public String serverCertificateStoreType;


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();

        // The APR connector always configures the CRL itself (AprEndpoint)
        // and only supports PEM files. It is not affected by this issue.
        Assume.assumeFalse("This test is only for the NIO and NIO2 connectors",
                connector.getProtocolHandlerClassName().contains("Apr"));

        if (useOpenSSL) {
            AprLifecycleListener listener = new AprLifecycleListener();
            Assume.assumeTrue("Tomcat Native is required for the OpenSSL implementation",
                    AprLifecycleListener.isAprAvailable());
            if (useOpenSSLTrust) {
                /*
                 * Certificate verification against a CRL using OpenSSL's own
                 * trust store does not work with Tomcat Native before 1.2.17
                 * (BZ 62094): with Tomcat Native 1.2.10 the revoked client
                 * certificate is accepted even though the CRL is configured,
                 * with or without this fix, as the PEM code path already
                 * configured the CRL.
                 */
                Assume.assumeTrue("CRL support for OpenSSL trust requires Tomcat Native 1.2.17 or later",
                        isTcnativeAtLeast(1, 2, 17));
            }
            listener.setSSLRandomSeed("/dev/urandom");
            StandardServer server = (StandardServer) tomcat.getServer();
            server.addLifecycleListener(listener);
        }
        Assert.assertTrue(connector.setProperty("sslImplementationName", sslImplementationName));

        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setSslProtocol("tls");
        // Use TLSv1.2 so a rejected client certificate always fails the handshake
        sslHostConfig.setProtocols(Constants.SSL_PROTO_TLSv1_2);
        sslHostConfig.setCertificateVerification("required");

        // Server certificate (issued by the standard test CA)
        if (KEYSTORE.equals(serverCertificateStoreType)) {
            sslHostConfig.setCertificateKeystoreFile(new File(LOCALHOST_JKS).getAbsolutePath());
        } else {
            sslHostConfig.setCertificateFile(new File(LOCALHOST_CERT_PEM).getAbsolutePath());
            sslHostConfig.setCertificateKeyFile(new File(LOCALHOST_KEY_PEM).getAbsolutePath());
        }

        // Client certificate trust (the CRL test CA)
        if (useOpenSSLTrust) {
            sslHostConfig.setCaCertificateFile(new File(CRL_CA_CERT_PEM).getAbsolutePath());
        } else {
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", loadCertificates(CRL_CA_CERT_PEM).get(0));
            sslHostConfig.setTrustStore(trustStore);
        }

        // The CRL revokes the user-crl-revoked certificate
        sslHostConfig.setCertificateRevocationListFile(new File(CRL_PEM).getAbsolutePath());

        connector.addSslHostConfig(sslHostConfig);

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");
    }


    /*
     * Control for testRevokedClientCertificateIsRejected(). A client
     * certificate that is not revoked must be accepted.
     */
    @Test
    public void testValidClientCertificateIsAccepted() throws Exception {
        configureClient(CLIENT_VALID_PEM);

        startAndCheckConnector();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * A client certificate listed in the configured CRL must be rejected.
     * With a server certificate from a key store, the OpenSSL based
     * implementation used to skip the CRL configuration entirely.
     */
    @Test
    public void testRevokedClientCertificateIsRejected() throws Exception {
        configureClient(CLIENT_REVOKED_PEM);

        startAndCheckConnector();

        ByteChunk res = null;
        try {
            res = getUrl("https://localhost:" + getPort() + "/");
        } catch (IOException expected) {
            // Expected. The TLS handshake failed as the client certificate has been revoked.
        }
        Assert.assertNull("Revoked client certificate was accepted", res);
    }


    /*
     * A CRL that cannot be loaded must not be silently ignored. If it is, the connector runs without the configured
     * revocation checking. The failure has to prevent the TLS configuration from being used.
     *
     * With a server certificate from a key store this also covers the case where the OpenSSL based implementations
     * skipped the CRL configuration entirely: the CRL file was never read, nothing failed and the connector served
     * requests. testValidClientCertificateIsAccepted() is the control for this test.
     */
    @Test
    public void testInvalidCrlIsNotIgnored() throws Exception {
        /*
         * Seal: Skipped for the Tomcat Native (tcnative) implementation. When the SSL context fails to initialise
         * because the CRL cannot be loaded, the subsequent native clean-up intermittently crashes the test JVM
         * (SIGSEGV in Java_org_apache_tomcat_jni_SSLContext_free, tcnative 2.0.15). This also happens with PEM server
         * certificates, where CRL loading is unchanged by this fix. The revocation fix for tcnative is still covered
         * by testRevokedClientCertificateIsRejected().
         */
        Assume.assumeFalse("tcnative SSLContext clean-up after a failed initialisation can crash the test JVM",
                OPENSSL_IMPLEMENTATION.equals(sslImplementationName));
        File invalidCrl = File.createTempFile("invalid-crl-", ".pem", getTemporaryDirectory());
        addDeleteOnTearDown(invalidCrl);
        Files.write(invalidCrl.toPath(), INVALID_CRL.getBytes(StandardCharsets.US_ASCII));

        Tomcat tomcat = getTomcatInstance();
        SSLHostConfig sslHostConfig = tomcat.getConnector().findSslHostConfigs()[0];
        sslHostConfig.setCertificateRevocationListFile(invalidCrl.getAbsolutePath());
        configureClient(CLIENT_VALID_PEM);

        tomcat.start();
        if (tomcat.getConnector().getState() != LifecycleState.STARTED) {
            // Expected. The CRL could not be loaded and the connector failed to start.
            return;
        }

        // The connector started. That is only acceptable if the TLS configuration cannot be used.
        Assert.assertTrue("Connector started with a CRL that could not be loaded", useOpenSSL);
        // For the OpenSSL based implementations the SSL context must not have been initialised
        Assert.assertEquals("OpenSSL context initialised with a CRL that could not be loaded", 0,
                sslHostConfig.getOpenSslContext().longValue());
    }


    private void startAndCheckConnector() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.start();
        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        if (useOpenSSL) {
            // Ensure the OpenSSL context was successfully initialised
            Long openSslContext = tomcat.getConnector().findSslHostConfigs()[0].getOpenSslContext();
            Assert.assertNotNull(openSslContext);
            Assert.assertNotEquals(0, openSslContext.longValue());
        }
    }


    private static boolean isTcnativeAtLeast(int major, int minor, int patch) {
        if (Library.TCN_MAJOR_VERSION != major) {
            return Library.TCN_MAJOR_VERSION > major;
        }
        if (Library.TCN_MINOR_VERSION != minor) {
            return Library.TCN_MINOR_VERSION > minor;
        }
        return Library.TCN_PATCH_VERSION >= patch;
    }


    private static void configureClient(String clientPem) throws Exception {
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);
        List<X509Certificate> chain = loadCertificates(clientPem);
        keyStore.setKeyEntry("client", loadPrivateKey(clientPem), JKS_PASS.toCharArray(),
                chain.toArray(new Certificate[chain.size()]));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, JKS_PASS.toCharArray());

        SSLContext sc = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_2);
        sc.init(kmf.getKeyManagers(), TesterSupport.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
    }


    /*
     * Minimal PEM support. Returns the base64 decoded content of every block of
     * the given type in the given file.
     */
    private static List<byte[]> readPemBlocks(String path, String type) throws IOException {
        List<byte[]> result = new ArrayList<>();
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(path), StandardCharsets.US_ASCII))) {
            StringBuilder content = null;
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.equals(begin)) {
                    content = new StringBuilder();
                } else if (line.equals(end)) {
                    if (content != null) {
                        result.add(Base64.decodeBase64(content.toString()));
                    }
                    content = null;
                } else if (content != null) {
                    content.append(line);
                }
            }
        }
        return result;
    }


    private static List<X509Certificate> loadCertificates(String path) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        List<X509Certificate> result = new ArrayList<>();
        for (byte[] der : readPemBlocks(path, "CERTIFICATE")) {
            result.add((X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der)));
        }
        Assert.assertFalse("No certificate found in " + path, result.isEmpty());
        return result;
    }


    private static PrivateKey loadPrivateKey(String path) throws Exception {
        List<byte[]> keys = readPemBlocks(path, "PRIVATE KEY");
        Assert.assertEquals("Expected one private key in " + path, 1, keys.size());
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keys.get(0)));
    }
}
