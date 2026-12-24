package org.bouncycastle.pkix.test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertificateFactory;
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
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuingDistributionPoint;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer;
import org.bouncycastle.pkix.util.ErrorBundle;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

/**
 * CVE-2026-103617: a delta CRL lists only the changes since its base CRL (RFC 5280 sec. 5.2.4), so one fetched from
 * a certificate's CRL distribution point cannot decide the certificate's status on its own. The reviewer now passes
 * it over (onlineDeltaCRL) and the review ends with no valid CRL found rather than with the certificate not revoked.
 * <p>
 * Ported from the sealed bcpkix-jdk18on 1.78+sp2p2 PKIXCertPathReviewerCrlDistPointTest#testFetchedDeltaCrlDoesNotDecide,
 * with the sibling's LocalServer and a trimmed Fixture (anchor issues the leaf, whose distribution point is the local
 * server). That class also tests the org.bouncycastle.x509.enableCRLDP gating and chain-trust rules of CVE QM6PF, which
 * this package does not carry, so only the CRL-selection tests are kept; the complete-CRL tests show the fetch path
 * runs in this distribution, so the delta test is not passing for want of a fetch.
 */
public class SealPKIXCertPathReviewerCrlDistPointTest
{
    private static final String ONLINE_DELTA = "CertPathReviewer.onlineDeltaCRL";
    private static final String ONLINE_VALID = "CertPathReviewer.onlineValidCRL";
    private static final String NOT_REVOKED = "CertPathReviewer.notRevoked";
    private static final String NO_VALID_CRL = "CertPathReviewer.noValidCrlFound";
    private static final String CERT_REVOKED = "CertPathReviewer.certRevoked";

    @Before
    public void setUp()
    {
        SealTestUtil.installProvider();
        if (Security.getProvider("BC") == null)
        {
            Security.addProvider(new SealPKIXCertPathReviewerCrlSelectionTest.CrlBcAliasProvider());
        }
    }

    /**
     * Compatibility, and proof that the fetch runs: a complete CRL served at the distribution point is used.
     */
    @Test
    public void testFetchedCompleteCrlIsUsed()
        throws Exception
    {
        LocalServer server = new LocalServer();
        try
        {
            Fixture f = new Fixture(server.getUrl());

            server.setBody(f.crl(server.getUrl(), null, null).getEncoded());

            List ids = reviewPkix(f);
            Assert.assertTrue(ids.toString(), ids.contains(ONLINE_VALID));
            Assert.assertTrue(ids.toString(), ids.contains(NOT_REVOKED));
            Assert.assertFalse(ids.toString(), ids.contains(ONLINE_DELTA) || ids.contains(NO_VALID_CRL));

            Assert.assertEquals(1, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    @Test
    public void testFetchedCompleteCrlStillRevokes()
        throws Exception
    {
        LocalServer server = new LocalServer();
        try
        {
            Fixture f = new Fixture(server.getUrl());

            server.setBody(f.crl(server.getUrl(), Fixture.EE_SERIAL, null).getEncoded());

            List ids = reviewPkix(f);
            Assert.assertTrue(ids.toString(), ids.contains(CERT_REVOKED));
            Assert.assertFalse(ids.toString(), ids.contains(NOT_REVOKED));
        }
        finally
        {
            server.close();
        }
    }

    /**
     * A delta CRL served at the certificate's distribution point lists only the changes since its base CRL, so it
     * is passed over and the review ends with no valid CRL found rather than with the certificate not revoked.
     */
    @Test
    public void testFetchedDeltaCrlDoesNotDecide()
        throws Exception
    {
        LocalServer server = new LocalServer();
        try
        {
            Fixture f = new Fixture(server.getUrl());

            server.setBody(f.crl(server.getUrl(), null, BigInteger.valueOf(10)).getEncoded());

            List ids = reviewPkix(f);
            Assert.assertTrue(ids.toString(), ids.contains(ONLINE_DELTA));
            Assert.assertTrue(ids.toString(), ids.contains(NO_VALID_CRL));
            Assert.assertFalse(ids.toString(), ids.contains(ONLINE_VALID) || ids.contains(NOT_REVOKED));

            Assert.assertEquals(1, server.getConnectionCount());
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
        PKIXCertPathReviewer reviewer = new PKIXCertPathReviewer(f.path, f.params);
        reviewer.isValidCertPath();

        List ids = new ArrayList();
        List[][] bundles = new List[][]{ reviewer.getNotifications(), reviewer.getErrors() };
        for (int b = 0; b != bundles.length; b++)
        {
            for (int i = 0; i != bundles[b].length; i++)
            {
                for (Iterator it = bundles[b][i].iterator(); it.hasNext();)
                {
                    ids.add(((ErrorBundle)it.next()).getId());
                }
            }
        }
        return ids;
    }

    /**
     * Counts the connections it accepts and answers each with the body it was given (a 404 when it has none).
     */
    private static class LocalServer
        extends Thread
    {
        private final ServerSocket serverSocket;
        private int connectionCount;
        private byte[] body;

        LocalServer()
            throws IOException
        {
            this.serverSocket = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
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
        }
    }

    /**
     * An anchor that issues a leaf whose single distribution point is the local server; the path carries only the
     * leaf and no CRL is in a store, so the reviewer has to fetch one.
     */
    private static class Fixture
    {
        static final BigInteger EE_SERIAL = BigInteger.valueOf(2);

        final CertPath path;
        final PKIXParameters params;

        private final KeyPair anchorKp;
        private final X509Certificate anchorCert;

        Fixture(String crlDistPoint)
            throws Exception
        {
            anchorKp = SealTestUtil.generateEc();
            KeyPair eeKp = SealTestUtil.generateEc();

            X500Name anchorName = new X500Name("CN=CRLDP Test Anchor");
            anchorCert = caCert(anchorName, anchorKp);

            GeneralNames dpNames = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, crlDistPoint));
            DistributionPoint dp = new DistributionPoint(new DistributionPointName(dpNames), null, null);

            X509Certificate eeCert = endEntityCert(anchorName, anchorKp, new X500Name("CN=CRLDP Test EE"), eeKp, dp);

            List certList = new ArrayList();
            certList.add(eeCert);
            path = CertificateFactory.getInstance("X.509", SealTestUtil.BC).generateCertPath(certList);

            params = new PKIXParameters(Collections.singleton(new TrustAnchor(anchorCert, null)));
            params.setRevocationEnabled(true);
        }

        /**
         * An in-date CRL from the anchor, carrying an issuing distribution point naming the passed in URL; a delta
         * CRL against base number baseCrlNumber when that is not null.
         */
        X509CRL crl(String issuingDistPointUrl, BigInteger revokedSerial, BigInteger baseCrlNumber)
            throws Exception
        {
            long now = System.currentTimeMillis();
            JcaX509v2CRLBuilder bldr = new JcaX509v2CRLBuilder(anchorCert, new Date(now - 60000L));
            bldr.setNextUpdate(new Date(now + 3600000L));
            GeneralNames idpNames = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, issuingDistPointUrl));
            bldr.addExtension(Extension.issuingDistributionPoint, true,
                new IssuingDistributionPoint(new DistributionPointName(idpNames), false, false));
            if (baseCrlNumber != null)
            {
                bldr.addExtension(Extension.cRLNumber, false, new CRLNumber(baseCrlNumber.add(BigInteger.valueOf(1))));
                bldr.addExtension(Extension.deltaCRLIndicator, true, new CRLNumber(baseCrlNumber));
            }
            if (revokedSerial != null)
            {
                bldr.addCRLEntry(revokedSerial, new Date(now - 60000L), CRLReason.keyCompromise);
            }

            return new JcaX509CRLConverter().setProvider(SealTestUtil.BC)
                .getCRL(bldr.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(SealTestUtil.BC).build(anchorKp.getPrivate())));
        }

        private static X509Certificate caCert(X500Name name, KeyPair kp)
            throws Exception
        {
            long now = System.currentTimeMillis();
            JcaX509v3CertificateBuilder bldr = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(1),
                new Date(now - 3600000L), new Date(now + 3600000L), name, kp.getPublic());
            bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
            bldr.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

            return new JcaX509CertificateConverter().setProvider(SealTestUtil.BC)
                .getCertificate(bldr.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(SealTestUtil.BC).build(kp.getPrivate())));
        }

        private static X509Certificate endEntityCert(X500Name issuerName, KeyPair issuerKp, X500Name name, KeyPair eeKp, DistributionPoint dp)
            throws Exception
        {
            long now = System.currentTimeMillis();
            JcaX509v3CertificateBuilder bldr = new JcaX509v3CertificateBuilder(issuerName, EE_SERIAL,
                new Date(now - 3600000L), new Date(now + 3600000L), name, eeKp.getPublic());
            bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            bldr.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            bldr.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[]{ dp }));

            return new JcaX509CertificateConverter().setProvider(SealTestUtil.BC)
                .getCertificate(bldr.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(SealTestUtil.BC).build(issuerKp.getPrivate())));
        }
    }
}
