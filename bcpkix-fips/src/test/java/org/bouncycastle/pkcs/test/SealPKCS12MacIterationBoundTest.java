package org.bouncycastle.pkcs.test;

import java.security.PrivateKey;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.MacData;
import org.bouncycastle.asn1.pkcs.Pfx;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.pkcs.PKCS12MacCalculatorBuilderProvider;
import org.bouncycastle.pkcs.PKCS12PfxPdu;
import org.bouncycastle.pkcs.PKCS12PfxPduBuilder;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcaPKCS12SafeBagBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCS12MacCalculatorBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCS12MacCalculatorBuilderProvider;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * The PKCS#12 MAC key is derived from the MacData iteration count of the PFX before the MAC can be
 * checked, so the count must be bounded rather than honouring an attacker-chosen CPU cost.
 */
public class SealPKCS12MacIterationBoundTest
{
    private static final String BC = SealTestUtil.BC;
    private static final char[] passwd = "Seal-PKCS12-Password-0123456789".toCharArray();
    private static final String PKCS12_MAX_IT_COUNT = "org.bouncycastle.pkcs12.max_it_count";

    @BeforeClass
    public static void setUp()
    {
        SealTestUtil.installProvider();
    }

    @Test
    public void testMacIterationCountDefaultBound()
        throws Exception
    {
        // The MAC key is derived from the MacData iteration count before the MAC can be checked, so an
        // attacker-supplied PFX declaring a count above the default bound must be refused up front.
        PKCS12PfxPdu pfx = withMacIterationCount(createKeyBagPfx(), 5000001);

        checkMacRejected(pfx, new JcePKCS12MacCalculatorBuilderProvider().setProvider(BC), "iteration count 5000001 greater than 5000000");
    }

    @Test
    public void testMacIterationCountBound()
        throws Exception
    {
        // a genuine PFX (iteration count 1024) verifies under the default bound, but is refused
        // once the bound is lowered below its iteration count.
        PKCS12PfxPdu pfx = createKeyBagPfx();

        Assert.assertEquals(1024, pfx.toASN1Structure().getMacData().getIterationCount().intValue());
        Assert.assertTrue(pfx.isMacValid(new JcePKCS12MacCalculatorBuilderProvider().setProvider(BC), passwd));

        String old = System.getProperty(PKCS12_MAX_IT_COUNT);
        System.setProperty(PKCS12_MAX_IT_COUNT, "1023");
        try
        {
            checkMacRejected(pfx, new JcePKCS12MacCalculatorBuilderProvider().setProvider(BC), "iteration count 1024 greater than 1023");
        }
        finally
        {
            if (old == null)
            {
                System.clearProperty(PKCS12_MAX_IT_COUNT);
            }
            else
            {
                System.setProperty(PKCS12_MAX_IT_COUNT, old);
            }
        }
    }

    @Test
    public void testDodgyInputs()
        throws Exception
    {
        // The MacData carries a negative iteration count. It is now rejected cleanly rather than
        // driving a zero-round KDF that silently produces a weak MAC key.
        PKCS12PfxPdu pfx = withMacIterationCount(createKeyBagPfx(), -1);

        checkMacRejected(pfx, new JcePKCS12MacCalculatorBuilderProvider().setProvider(BC), "negative iteration count found");
    }

    private static PKCS12PfxPdu createKeyBagPfx()
        throws Exception
    {
        OutputEncryptor encOut = new JcePKCSPBEOutputEncryptorBuilder(NISTObjectIdentifiers.id_aes256_CBC).setProvider(BC).build(passwd);
        PrivateKey privKey = SealTestUtil.ecSignKeyPair().getPrivate();

        PKCS12PfxPduBuilder builder = new PKCS12PfxPduBuilder();

        builder.addEncryptedData(encOut, new JcaPKCS12SafeBagBuilder(privKey).build());

        return builder.build(new JcePKCS12MacCalculatorBuilder().setProvider(BC), passwd);
    }

    private static PKCS12PfxPdu withMacIterationCount(PKCS12PfxPdu pfx, int iterationCount)
        throws Exception
    {
        Pfx pfxStruct = pfx.toASN1Structure();
        MacData macData = pfxStruct.getMacData();

        Pfx dodgy = new Pfx(pfxStruct.getAuthSafe(), new MacData(macData.getMac(), macData.getSalt(), iterationCount));

        // round trip through the encoding, as an attacker supplied blob would arrive.
        return new PKCS12PfxPdu(dodgy.getEncoded());
    }

    private static void checkMacRejected(PKCS12PfxPdu pfx, PKCS12MacCalculatorBuilderProvider macProvider, String message)
    {
        try
        {
            pfx.isMacValid(macProvider, passwd);
            Assert.fail("dodgy MAC iteration count not rejected");
        }
        catch (PKCSException e)
        {
            Assert.assertTrue("unexpected message: " + e.getMessage(), e.getMessage().endsWith(message));
        }
    }
}
