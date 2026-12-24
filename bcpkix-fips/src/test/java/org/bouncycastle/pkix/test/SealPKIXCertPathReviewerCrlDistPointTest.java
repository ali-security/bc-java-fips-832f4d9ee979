package org.bouncycastle.pkix.test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.Iterator;
import java.util.List;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuingDistributionPoint;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

/**
 * CVE SEAL-2026-QM6PF (SSRF through CRL distribution points) and CVE-2026-103617 (a fetched delta CRL).
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 PKIXCertPathReviewerCrlDistPointTest (JUnit 3) to JUnit 4 for the
 * BCFIPS provider; the legacy org.bouncycastle.x509 reviewer asserts are not here (no such class in this distribution).
 * <p>
 * The pkix PKIXCertPathReviewer may only fetch a CRL from a certificate's CRL distribution
 * point when org.bouncycastle.x509.enableCRLDP is set, as CertPathValidator and
 * X509RevocationChecker require, and only for a certificate whose issuer chain passed every check
 * back to a trust anchor - not for one issued under an end entity certificate or a revoked
 * intermediate. A CRL that is fetched has to cover the certificate as a local one must, and a
 * distribution point carrying only cRLIssuer is passed over rather than failing the review.
 * A local server records whether a connection arrived, and can serve a CRL.
 */
public class SealPKIXCertPathReviewerCrlDistPointTest
{
    private static final String BC = SealTestUtil.BC;

    private static final String X509_ENABLE_CRLDP = "org.bouncycastle.x509.enableCRLDP";

    private static final String FETCH_DISABLED = "CertPathReviewer.crlDistPtFetchDisabled";
    private static final String FETCH_UNTRUSTED = "CertPathReviewer.crlDistPtFetchUntrusted";
    private static final String LOAD_ERROR = "CertPathReviewer.loadCrlDistPointError";
    private static final String ONLINE_VALID = "CertPathReviewer.onlineValidCRL";
    private static final String ONLINE_OUT_OF_SCOPE = "CertPathReviewer.onlineCRLOutOfScope";
    private static final String NOT_REVOKED = "CertPathReviewer.notRevoked";
    private static final String NO_VALID_CRL = "CertPathReviewer.noValidCrlFound";
    private static final String NO_CA_CERT = "CertPathReviewer.noCACert";
    private static final String CERT_REVOKED = "CertPathReviewer.certRevoked";
    private static final String ONLINE_DELTA = "CertPathReviewer.onlineDeltaCRL";

    @Before
    public void setUp()
    {
        SealTestUtil.installProvider();
        if (Security.getProvider("BC") == null)
        {
            Security.addProvider(new SealPKIXCertPathReviewerCrlSelectionTest.CrlBcAliasProvider());
        }
        System.getProperties().remove(X509_ENABLE_CRLDP);
    }

    @After
    public void tearDown()
    {
        System.getProperties().remove(X509_ENABLE_CRLDP);
    }

    @Test
    public void testNoFetchByDefault()
        throws Exception
    {
        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);

            Assert.assertTrue(reviewPkix(f).contains(FETCH_DISABLED));
            Assert.assertEquals("connection made with CRLDP fetching disabled", 0, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    @Test
    public void testNoFetchForUntrustedChain()
        throws Exception
    {
        System.setProperty(X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.UNTRUSTED);

            Assert.assertTrue(reviewPkix(f).contains(FETCH_UNTRUSTED));
            Assert.assertEquals("connection made for a chain with no trust anchor", 0, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * The issuer verifies back to the anchor, but is an end entity certificate: the leaf's
     * signature checks out and the chain still carries an error above it.
     */
    @Test
    public void testNoFetchUnderEndEntityIssuer()
        throws Exception
    {
        System.setProperty(X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.VIA_END_ENTITY);

            List pkixIds = reviewPkix(f);
            Assert.assertTrue(pkixIds.contains(NO_CA_CERT));
            Assert.assertTrue(pkixIds.contains(FETCH_UNTRUSTED));
            Assert.assertFalse(pkixIds.contains(LOAD_ERROR));

            Assert.assertEquals("connection made for a certificate issued under an end entity certificate", 0, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * The intermediate is a proper CA under the anchor, but a CRL in the local store revokes it.
     */
    @Test
    public void testNoFetchUnderRevokedIssuer()
        throws Exception
    {
        System.setProperty(X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.VIA_REVOKED_CA);

            List pkixIds = reviewPkix(f);
            Assert.assertTrue(pkixIds.contains(CERT_REVOKED));
            Assert.assertTrue(pkixIds.contains(FETCH_UNTRUSTED));
            Assert.assertFalse(pkixIds.contains(LOAD_ERROR));

            Assert.assertEquals("connection made for a certificate issued under a revoked CA", 0, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    @Test
    public void testFetchWhenEnabledAndTrusted()
        throws Exception
    {
        System.setProperty(X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);

            List pkixIds = reviewPkix(f);
            Assert.assertTrue(pkixIds.contains(LOAD_ERROR));
            Assert.assertFalse(pkixIds.contains(FETCH_DISABLED) || pkixIds.contains(FETCH_UNTRUSTED));

            Assert.assertEquals(1, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * A fetched CRL has to cover the certificate under the RFC 5280 sec. 6.3.3 rules: one whose
     * issuing distribution point names the certificate's distribution point is used, one naming
     * another distribution point is passed over and the review ends with no valid CRL found rather
     * than with the certificate not revoked.
     */
    @Test
    public void testFetchedCrlMustCoverCertificate()
        throws Exception
    {
        System.setProperty(X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);

            server.setBody(f.crl(server.getUrl()).getEncoded());

            List pkixIds = reviewPkix(f);
            Assert.assertTrue(pkixIds.contains(ONLINE_VALID));
            Assert.assertTrue(pkixIds.contains(NOT_REVOKED));
            Assert.assertFalse(pkixIds.contains(NO_VALID_CRL));

            server.setBody(f.crl("http://127.0.0.1:1/other-partition").getEncoded());

            pkixIds = reviewPkix(f);
            Assert.assertTrue(pkixIds.contains(ONLINE_OUT_OF_SCOPE));
            Assert.assertTrue(pkixIds.contains(NO_VALID_CRL));
            Assert.assertFalse(pkixIds.contains(ONLINE_VALID) || pkixIds.contains(NOT_REVOKED));

            Assert.assertEquals(2, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * RFC 5280 sec. 4.2.1.13 lets a DistributionPoint carry cRLIssuer and no distributionPoint;
     * the review has to complete rather than throw.
     */
    @Test
    public void testCrlIssuerOnlyDistributionPoint()
        throws Exception
    {
        Fixture f = new Fixture(null, Fixture.CRL_ISSUER_ONLY);

        List pkixIds = reviewPkix(f);
        Assert.assertTrue(pkixIds.contains(NO_VALID_CRL));
        Assert.assertFalse(pkixIds.contains(FETCH_DISABLED));
    }

    @Test
    public void testStalledServerTimesOut()
        throws Exception
    {
        System.setProperty(X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(true);
        try
        {
            final Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);
            final List[] results = new List[1];

            Thread pkix = new Thread()
            {
                public void run()
                {
                    try
                    {
                        results[0] = reviewPkix(f);
                    }
                    catch (Exception e)
                    {
                        // results[0] stays null
                    }
                }
            };
            pkix.setDaemon(true);
            pkix.start();
            pkix.join(60000);

            Assert.assertFalse("pkix reviewer still waiting on a stalled server", pkix.isAlive());
            Assert.assertTrue(results[0].contains(LOAD_ERROR));
        }
        finally
        {
            server.close();
        }
    }

    /**
     * A delta CRL served at the certificate's distribution point lists only the changes since its
     * base CRL (RFC 5280 sec. 5.2.4), so it is passed over and the review ends with no valid CRL
     * found rather than with the certificate not revoked (CVE-2026-103617).
     */
    @Test
    public void testFetchedDeltaCrlDoesNotDecide()
        throws Exception
    {
        System.setProperty(X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);

            server.setBody(f.deltaCrl(server.getUrl()).getEncoded());

            List pkixIds = reviewPkix(f);
            Assert.assertTrue(pkixIds.toString(), pkixIds.contains(ONLINE_DELTA));
            Assert.assertTrue(pkixIds.toString(), pkixIds.contains(NO_VALID_CRL));
            Assert.assertFalse(pkixIds.toString(), pkixIds.contains(ONLINE_VALID) || pkixIds.contains(NOT_REVOKED));

            Assert.assertEquals(1, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * Compatibility: a complete CRL listing the certificate's serial still revokes it when fetched.
     */
    @Test
    public void testFetchedCompleteCrlStillRevokes()
        throws Exception
    {
        System.setProperty(X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);

            server.setBody(f.crl(server.getUrl(), BigInteger.valueOf(2)).getEncoded());

            List pkixIds = reviewPkix(f);
            Assert.assertTrue(pkixIds.toString(), pkixIds.contains(CERT_REVOKED));
            Assert.assertFalse(pkixIds.toString(), pkixIds.contains(NOT_REVOKED));
        }
        finally
        {
            server.close();
        }
    }

    /**
     * @return the ids of every notification and error the review produced, for all certificates.
     */
    private static List reviewPkix(Fixture f)
        throws Exception
    {
        org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer reviewer =
            new org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer(f.path, f.params);
        reviewer.isValidCertPath();

        List ids = new ArrayList();
        List[][] bundles = new List[][]{ reviewer.getNotifications(), reviewer.getErrors() };
        for (int b = 0; b != bundles.length; b++)
        {
            for (int i = 0; i != bundles[b].length; i++)
            {
                for (Iterator it = bundles[b][i].iterator(); it.hasNext();)
                {
                    ids.add(((org.bouncycastle.pkix.util.ErrorBundle)it.next()).getId());
                }
            }
        }
        return ids;
    }

    /**
     * Counts the connections it accepts, and either answers each with the body it was given (a
     * 404 when it has none) or holds it open without a response.
     */
    private static class LocalServer
        extends Thread
    {
        private final ServerSocket serverSocket;
        private final boolean stall;
        private final List held = Collections.synchronizedList(new ArrayList());
        private int connectionCount;
        private byte[] body;

        LocalServer(boolean stall)
            throws IOException
        {
            this.serverSocket = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
            this.stall = stall;
            setDaemon(true);
            start();
        }

        String getUrl()
        {
            return "http://127.0.0.1:" + serverSocket.getLocalPort() + "/crl";
        }

        synchronized int getConnectionCount()
        {
            return connectionCount;
        }

        synchronized void setBody(byte[] body)
        {
            this.body = body;
        }

        private synchronized byte[] getBody()
        {
            return body;
        }

        public void run()
        {
            try
            {
                for (;;)
                {
                    Socket s = serverSocket.accept();
                    synchronized (this)
                    {
                        connectionCount++;
                    }
                    if (stall)
                    {
                        held.add(s);
                        continue;
                    }

                    InputStream in = s.getInputStream();
                    int state = 0;
                    int b;
                    while (state < 4 && (b = in.read()) >= 0)
                    {
                        state = (b == ((state % 2 == 0) ? '\r' : '\n')) ? state + 1 : 0;
                    }
                    OutputStream out = s.getOutputStream();
                    byte[] content = getBody();
                    if (content == null)
                    {
                        out.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes("US-ASCII"));
                    }
                    else
                    {
                        out.write(("HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: "
                            + content.length + "\r\nConnection: close\r\n\r\n").getBytes("US-ASCII"));
                        out.write(content);
                    }
                    out.flush();
                    s.close();
                }
            }
            catch (IOException e)
            {
                // server closed
            }
        }

        void close()
            throws IOException
        {
            serverSocket.close();
            synchronized (held)
            {
                for (Iterator it = held.iterator(); it.hasNext();)
                {
                    ((Socket)it.next()).close();
                }
            }
        }
    }

    private static class Fixture
    {
        /** anchor issues the leaf. */
        static final int TRUSTED = 0;
        /** an unrelated self-signed CA issues the leaf; the path carries it and chains to nothing. */
        static final int UNTRUSTED = 1;
        /** anchor issues an end entity certificate, which issues the leaf. */
        static final int VIA_END_ENTITY = 2;
        /** anchor issues a CA certificate it has revoked in a CRL on the local store, which issues the leaf. */
        static final int VIA_REVOKED_CA = 3;
        /** anchor issues the leaf, whose single distribution point carries only cRLIssuer. */
        static final int CRL_ISSUER_ONLY = 4;

        final CertPath path;
        final PKIXParameters params;

        private final X500Name anchorName;
        private final KeyPair anchorKp;
        private final X509Certificate anchorCert;
        private final String crlDistPoint;

        Fixture(String crlDistPoint, int mode)
            throws Exception
        {
            this.crlDistPoint = crlDistPoint;

            anchorKp = SealTestUtil.generateEc();
            KeyPair otherKp = SealTestUtil.generateEc();
            KeyPair midKp = SealTestUtil.generateEc();
            KeyPair eeKp = SealTestUtil.generateEc();

            anchorName = new X500Name("CN=CRLDP Test Anchor");
            X500Name otherName = new X500Name("CN=CRLDP Test Unrelated CA");
            X500Name midName = new X500Name("CN=CRLDP Test Intermediate");

            anchorCert = caCert(anchorName, anchorKp);
            X509Certificate otherCert = caCert(otherName, otherKp);

            X500Name issuerName;
            PrivateKey issuerKey;
            X509Certificate midCert = null;
            X509CRL localCrl = null;
            switch (mode)
            {
            case UNTRUSTED:
                issuerName = otherName;
                issuerKey = otherKp.getPrivate();
                midCert = otherCert;
                break;
            case VIA_END_ENTITY:
                midCert = endEntityCert(anchorName, anchorKp.getPrivate(), midName, midKp.getPublic(), null, BigInteger.valueOf(3));
                issuerName = midName;
                issuerKey = midKp.getPrivate();
                break;
            case VIA_REVOKED_CA:
                midCert = caCert(anchorName, anchorKp.getPrivate(), midName, midKp.getPublic(), BigInteger.valueOf(3));
                issuerName = midName;
                issuerKey = midKp.getPrivate();
                localCrl = crl(null, midCert.getSerialNumber());
                break;
            default:
                issuerName = anchorName;
                issuerKey = anchorKp.getPrivate();
            }

            DistributionPoint dp;
            if (mode == CRL_ISSUER_ONLY)
            {
                dp = new DistributionPoint(null, null, new GeneralNames(new GeneralName(GeneralName.directoryName, anchorName)));
            }
            else
            {
                GeneralNames dpNames = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, crlDistPoint));
                dp = new DistributionPoint(new DistributionPointName(dpNames), null, null);
            }
            X509Certificate eeCert = endEntityCert(issuerName, issuerKey, new X500Name("CN=CRLDP Test EE"), eeKp.getPublic(), dp, BigInteger.valueOf(2));

            List certList = new ArrayList();
            certList.add(eeCert);
            if (midCert != null)
            {
                certList.add(midCert);
            }
            path = CertificateFactory.getInstance("X.509", BC).generateCertPath(certList);

            params = new PKIXParameters(Collections.singleton(new TrustAnchor(anchorCert, null)));
            params.setRevocationEnabled(true);
            if (localCrl != null)
            {
                params.addCertStore(CertStore.getInstance("Collection",
                    new CollectionCertStoreParameters(Collections.singleton(localCrl)), BC));
            }
        }

        /**
         * An in-date CRL from the anchor with no entries, carrying an issuing distribution point
         * naming the passed in URL when there is one.
         */
        X509CRL crl(String issuingDistPointUrl)
            throws Exception
        {
            return crl(issuingDistPointUrl, null, null);
        }

        /**
         * An in-date delta CRL from the anchor with no entries, against base CRL number 10,
         * carrying an issuing distribution point naming the passed in URL.
         */
        X509CRL deltaCrl(String issuingDistPointUrl)
            throws Exception
        {
            return crl(issuingDistPointUrl, null, BigInteger.valueOf(10));
        }

        X509CRL crl(String issuingDistPointUrl, BigInteger revokedSerial)
            throws Exception
        {
            return crl(issuingDistPointUrl, revokedSerial, null);
        }

        private X509CRL crl(String issuingDistPointUrl, BigInteger revokedSerial, BigInteger baseCrlNumber)
            throws Exception
        {
            long now = System.currentTimeMillis();
            JcaX509v2CRLBuilder bldr = new JcaX509v2CRLBuilder(anchorCert, new Date(now - 60000L));
            bldr.setNextUpdate(new Date(now + 3600000L));
            if (issuingDistPointUrl != null)
            {
                GeneralNames idpNames = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, issuingDistPointUrl));
                bldr.addExtension(Extension.issuingDistributionPoint, true,
                    new IssuingDistributionPoint(new DistributionPointName(idpNames), false, false));
            }
            if (baseCrlNumber != null)
            {
                bldr.addExtension(Extension.cRLNumber, false, new CRLNumber(baseCrlNumber.add(BigInteger.valueOf(1))));
                bldr.addExtension(Extension.deltaCRLIndicator, true, new CRLNumber(baseCrlNumber));
            }
            if (revokedSerial != null)
            {
                bldr.addCRLEntry(revokedSerial, new Date(now - 60000L), CRLReason.keyCompromise);
            }

            return new JcaX509CRLConverter().setProvider(BC)
                .getCRL(bldr.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(anchorKp.getPrivate())));
        }

        private static X509Certificate caCert(X500Name name, KeyPair kp)
            throws Exception
        {
            return caCert(name, kp.getPrivate(), name, kp.getPublic(), BigInteger.valueOf(1));
        }

        private static X509Certificate caCert(X500Name issuerName, PrivateKey issuerKey, X500Name name, PublicKey pub, BigInteger serial)
            throws Exception
        {
            long now = System.currentTimeMillis();
            JcaX509v3CertificateBuilder bldr = new JcaX509v3CertificateBuilder(issuerName, serial,
                new Date(now - 3600000L), new Date(now + 3600000L), name, pub);
            // a path length is set because this tree's PKIXCertPathReviewer.checkPathLength throws a NullPointerException for a
            // CA certificate whose basicConstraints carry none (new ASN1Integer(null)); not part of this fix
            bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(5));
            bldr.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

            return new JcaX509CertificateConverter().setProvider(BC)
                .getCertificate(bldr.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(issuerKey)));
        }

        private static X509Certificate endEntityCert(X500Name issuerName, PrivateKey issuerKey, X500Name name, PublicKey pub,
            DistributionPoint dp, BigInteger serial)
            throws Exception
        {
            long now = System.currentTimeMillis();
            JcaX509v3CertificateBuilder bldr = new JcaX509v3CertificateBuilder(issuerName, serial,
                new Date(now - 3600000L), new Date(now + 3600000L), name, pub);
            bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            bldr.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            if (dp != null)
            {
                bldr.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[]{ dp }));
            }

            return new JcaX509CertificateConverter().setProvider(BC)
                .getCertificate(bldr.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(issuerKey)));
        }
    }
}
