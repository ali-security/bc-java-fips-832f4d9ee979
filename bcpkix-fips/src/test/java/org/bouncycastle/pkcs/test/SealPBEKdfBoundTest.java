package org.bouncycastle.pkcs.test;

import java.math.BigInteger;

import javax.crypto.Cipher;
import javax.crypto.spec.PBEParameterSpec;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.EncryptionScheme;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBEParameter;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PKCS12PBEParams;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.crypto.PasswordConverter;
import org.bouncycastle.crypto.util.ScryptConfig;
import org.bouncycastle.jcajce.PBKDF1Key;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfoBuilder;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * The key-derivation cost parameters of a password-protected PKCS#8 / PEM private key (the PBKDF2
 * iteration count and scrypt N/r/p of PBES2, the PBKDF1 iteration count of PKCS#5 v1.5 PBES1, and the
 * PKCS#12 KDF iteration count of the PKCS#12 PBE schemes) travel
 * in the unauthenticated encrypted-key container, so they must be bounded before the key derivation
 * runs rather than honouring an attacker-chosen CPU / memory cost.
 */
public class SealPBEKdfBoundTest
{
    private static final String BC = SealTestUtil.BC;
    private static final char[] PASSWORD = "Seal-PKCS8-Password-0123456789".toCharArray();

    private static final String PBE_MAX_ITERATION_COUNT = "org.bouncycastle.pbe.max_iteration_count";
    private static final String PBE_MAX_SCRYPT_MEMORY = "org.bouncycastle.pbe.max_scrypt_memory";

    private static final int ITERATION_COUNT = 2048;

    private static PrivateKeyInfo pkInfo;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        pkInfo = PrivateKeyInfo.getInstance(SealTestUtil.ecSignKeyPair().getPrivate().getEncoded());
    }

    private static String setProperty(String name, String value)
    {
        String old = System.getProperty(name);
        System.setProperty(name, value);
        return old;
    }

    private static void restoreProperty(String name, String old)
    {
        if (old == null)
        {
            System.clearProperty(name);
        }
        else
        {
            System.setProperty(name, old);
        }
    }

    private static InputDecryptorProvider pkcsDecryptor()
        throws Exception
    {
        return new JcePKCSPBEInputDecryptorProviderBuilder().setProvider(BC).build(PASSWORD);
    }

    private static InputDecryptorProvider openSslDecryptor()
        throws Exception
    {
        return new JceOpenSSLPKCS8DecryptorProviderBuilder().setProvider(BC).build(PASSWORD);
    }

    private static void assertDecrypts(PKCS8EncryptedPrivateKeyInfo encInfo, InputDecryptorProvider decryptor)
        throws Exception
    {
        Assert.assertEquals(pkInfo, encInfo.decryptPrivateKeyInfo(decryptor));
    }

    private static void assertRejected(PKCS8EncryptedPrivateKeyInfo encInfo, InputDecryptorProvider decryptor, String expected)
        throws Exception
    {
        try
        {
            encInfo.decryptPrivateKeyInfo(decryptor);
            Assert.fail("excessive key-derivation cost accepted");
        }
        catch (PKCSException e)
        {
            Assert.assertTrue("unexpected message: " + e.getMessage(), e.getMessage().indexOf(expected) >= 0);
        }
    }

    private static PKCS8EncryptedPrivateKeyInfo reparse(AlgorithmIdentifier algId, byte[] encryptedData)
        throws Exception
    {
        // round trip through the encoding, as an attacker-supplied key would arrive
        return new PKCS8EncryptedPrivateKeyInfo(new EncryptedPrivateKeyInfo(algId, encryptedData).getEncoded());
    }

    private static PKCS8EncryptedPrivateKeyInfo pbkdf2Encrypted(AlgorithmIdentifier prf)
        throws Exception
    {
        JcePKCSPBEOutputEncryptorBuilder encBldr = new JcePKCSPBEOutputEncryptorBuilder(NISTObjectIdentifiers.id_aes256_CBC)
            .setIterationCount(ITERATION_COUNT)
            .setProvider(BC);
        if (prf != null)
        {
            encBldr.setPRF(prf);
        }

        PKCS8EncryptedPrivateKeyInfo encInfo = new PKCS8EncryptedPrivateKeyInfoBuilder(pkInfo).build(encBldr.build(PASSWORD));

        return reparse(encInfo.getEncryptionAlgorithm(), encInfo.getEncryptedData());
    }

    private static PKCS8EncryptedPrivateKeyInfo scryptEncrypted(int n, int r, int p)
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = new PKCS8EncryptedPrivateKeyInfoBuilder(pkInfo).build(
            new JcePKCSPBEOutputEncryptorBuilder(new ScryptConfig.Builder(n, r, p).build(), NISTObjectIdentifiers.id_aes256_CBC)
                .setProvider(BC)
                .build(PASSWORD));

        return reparse(encInfo.getEncryptionAlgorithm(), encInfo.getEncryptedData());
    }

    private static PKCS8EncryptedPrivateKeyInfo pbes1Encrypted(ASN1ObjectIdentifier pbeAlg, int iterationCount)
        throws Exception
    {
        byte[] salt = new byte[8];
        for (int i = 0; i != salt.length; i++)
        {
            salt[i] = (byte)(i * 11 + 5);
        }

        Cipher cipher = Cipher.getInstance(pbeAlg.getId(), BC);
        cipher.init(Cipher.ENCRYPT_MODE, new PBKDF1Key(PASSWORD, PasswordConverter.ASCII), new PBEParameterSpec(salt, iterationCount));

        byte[] encryptedData = cipher.doFinal(pkInfo.getEncoded());

        return reparse(new AlgorithmIdentifier(pbeAlg, new PBEParameter(salt, iterationCount)), encryptedData);
    }

    /**
     * Replace the PBES2 key-derivation parameters of encInfo with the given ones, keeping the
     * encryption scheme and ciphertext as generated.
     */
    private static PKCS8EncryptedPrivateKeyInfo withKdfParams(PKCS8EncryptedPrivateKeyInfo encInfo, ASN1Encodable kdfParams)
        throws Exception
    {
        PBES2Parameters pbes2 = PBES2Parameters.getInstance(encInfo.getEncryptionAlgorithm().getParameters());
        KeyDerivationFunc func = pbes2.getKeyDerivationFunc();
        EncryptionScheme scheme = pbes2.getEncryptionScheme();

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new AlgorithmIdentifier(func.getAlgorithm(), kdfParams));
        v.add(scheme);

        return reparse(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, new DERSequence(v)), encInfo.getEncryptedData());
    }

    /**
     * Replace the PBKDF2 iterationCount of a PBES2-protected key, keeping the salt and prf as generated.
     */
    private static PKCS8EncryptedPrivateKeyInfo withPbkdf2IterationCount(PKCS8EncryptedPrivateKeyInfo encInfo, BigInteger iterationCount)
        throws Exception
    {
        PBES2Parameters pbes2 = PBES2Parameters.getInstance(encInfo.getEncryptionAlgorithm().getParameters());
        ASN1Sequence kdfParams = ASN1Sequence.getInstance(pbes2.getKeyDerivationFunc().getParameters().toASN1Primitive());

        ASN1EncodableVector v = new ASN1EncodableVector();
        for (int i = 0; i != kdfParams.size(); i++)
        {
            v.add(i == 1 ? new ASN1Integer(iterationCount) : kdfParams.getObjectAt(i));
        }

        return withKdfParams(encInfo, new DERSequence(v));
    }

    /**
     * Replace the scrypt cost parameters of a PBES2-protected key, keeping the salt as generated.
     */
    private static PKCS8EncryptedPrivateKeyInfo withScryptCost(PKCS8EncryptedPrivateKeyInfo encInfo, BigInteger n, BigInteger r, BigInteger p)
        throws Exception
    {
        PBES2Parameters pbes2 = PBES2Parameters.getInstance(encInfo.getEncryptionAlgorithm().getParameters());
        Assert.assertEquals(MiscObjectIdentifiers.id_scrypt, pbes2.getKeyDerivationFunc().getAlgorithm());
        ASN1Sequence kdfParams = ASN1Sequence.getInstance(pbes2.getKeyDerivationFunc().getParameters().toASN1Primitive());

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(kdfParams.getObjectAt(0));
        v.add(new ASN1Integer(n));
        v.add(new ASN1Integer(r));
        v.add(new ASN1Integer(p));

        return withKdfParams(encInfo, new DERSequence(v));
    }

    /**
     * Replace the PBKDF1 iterationCount of a PBES1-protected key, keeping the salt as generated.
     */
    private static PKCS8EncryptedPrivateKeyInfo withPbes1IterationCount(PKCS8EncryptedPrivateKeyInfo encInfo, BigInteger iterationCount)
        throws Exception
    {
        AlgorithmIdentifier algId = encInfo.getEncryptionAlgorithm();
        PBEParameter params = PBEParameter.getInstance(algId.getParameters());

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new DEROctetString(params.getSalt()));
        v.add(new ASN1Integer(iterationCount));

        return reparse(new AlgorithmIdentifier(algId.getAlgorithm(), new DERSequence(v)), encInfo.getEncryptedData());
    }

    /**
     * An attacker-crafted pbeWithSHAAnd3-KeyTripleDES-CBC protected key declaring the given PKCS#12 KDF iteration count.
     */
    private static PKCS8EncryptedPrivateKeyInfo pkcs12PbeContainer(BigInteger iterationCount)
        throws Exception
    {
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new DEROctetString(new byte[20]));
        v.add(new ASN1Integer(iterationCount));

        return reparse(new AlgorithmIdentifier(PKCSObjectIdentifiers.pbeWithSHAAnd3_KeyTripleDES_CBC,
            PKCS12PBEParams.getInstance(new DERSequence(v))), new byte[32]);
    }

    //
    // JcePKCSPBEInputDecryptorProviderBuilder - PBES2 / PBKDF2
    //

    @Test
    public void testPbkdf2IterationCountBound()
        throws Exception
    {
        // The PBES2/PBKDF2 iteration count travels in the unauthenticated encrypted-key container,
        // so it must be bounded before the key-derivation runs. Encrypt with the writer's count,
        // then decrypt with the bound lowered below it: decryption must be rejected before
        // the derivation rather than honouring an attacker-chosen cost.
        PKCS8EncryptedPrivateKeyInfo encInfo = pbkdf2Encrypted(
            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE));

        String old = setProperty(PBE_MAX_ITERATION_COUNT, "1");
        try
        {
            assertRejected(encInfo, pkcsDecryptor(), "greater than 1");
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    @Test
    public void testPbkdf2IterationCountWithinBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = pbkdf2Encrypted(
            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE));

        // the default bound is far above any sensible writer setting
        assertDecrypts(encInfo, pkcsDecryptor());

        String old = setProperty(PBE_MAX_ITERATION_COUNT, Integer.toString(ITERATION_COUNT));
        try
        {
            assertDecrypts(encInfo, pkcsDecryptor());

            System.setProperty(PBE_MAX_ITERATION_COUNT, Integer.toString(ITERATION_COUNT - 1));

            assertRejected(encInfo, pkcsDecryptor(),
                "iteration count (" + ITERATION_COUNT + ") greater than " + (ITERATION_COUNT - 1));
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    @Test
    public void testPbkdf2IterationCountDefaultBound()
        throws Exception
    {
        // an attacker-supplied key declaring a count above the default bound is refused before the KDF runs
        PKCS8EncryptedPrivateKeyInfo encInfo = withPbkdf2IterationCount(
            pbkdf2Encrypted(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE)),
            BigInteger.valueOf(10000001));

        assertRejected(encInfo, pkcsDecryptor(), "iteration count (10000001) greater than 10000000");
    }

    @Test
    public void testPbkdf2DodgyIterationCount()
        throws Exception
    {
        // counts that do not fit in a non-negative int must be refused rather than truncated
        PKCS8EncryptedPrivateKeyInfo encInfo = pbkdf2Encrypted(null);

        assertRejected(withPbkdf2IterationCount(encInfo, BigInteger.ONE.shiftLeft(31)), pkcsDecryptor(), "invalid iteration count");
        assertRejected(withPbkdf2IterationCount(encInfo, BigInteger.valueOf(-1)), pkcsDecryptor(), "invalid iteration count");
    }

    //
    // JcePKCSPBEInputDecryptorProviderBuilder - PBES2 / scrypt
    //

    @Test
    public void testScryptCostBound()
        throws Exception
    {
        // N = 1024, r = 8 needs 128 * N * r = 1 MiB of scrypt working memory
        PKCS8EncryptedPrivateKeyInfo encInfo = scryptEncrypted(1024, 8, 1);

        assertDecrypts(encInfo, pkcsDecryptor());

        String old = setProperty(PBE_MAX_SCRYPT_MEMORY, Integer.toString(1024 * 1024));
        try
        {
            assertDecrypts(encInfo, pkcsDecryptor());

            System.setProperty(PBE_MAX_SCRYPT_MEMORY, Integer.toString(1024 * 1024 - 1));

            assertRejected(encInfo, pkcsDecryptor(), "scrypt cost parameters require more than 1048575 bytes");
        }
        finally
        {
            restoreProperty(PBE_MAX_SCRYPT_MEMORY, old);
        }
    }

    @Test
    public void testScryptCostDefaultBound()
        throws Exception
    {
        // N = 2^21, r = 8 declares 2 GiB of scrypt working memory, above the 1 GiB default bound
        PKCS8EncryptedPrivateKeyInfo encInfo = withScryptCost(scryptEncrypted(1024, 8, 1),
            BigInteger.ONE.shiftLeft(21), BigInteger.valueOf(8), BigInteger.ONE);

        assertRejected(encInfo, pkcsDecryptor(), "scrypt cost parameters require more than 1073741824 bytes");
    }

    @Test
    public void testScryptBlockSizeBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = withScryptCost(scryptEncrypted(1024, 8, 1),
            BigInteger.valueOf(2), BigInteger.valueOf(1025), BigInteger.ONE);

        assertRejected(encInfo, pkcsDecryptor(), "scrypt block size (1025) greater than 1024");
    }

    @Test
    public void testScryptDodgyParameters()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = scryptEncrypted(1024, 8, 1);

        assertRejected(withScryptCost(encInfo, BigInteger.ZERO, BigInteger.valueOf(8), BigInteger.ONE),
            pkcsDecryptor(), "invalid scrypt parameters");
        assertRejected(withScryptCost(encInfo, BigInteger.valueOf(1024), BigInteger.valueOf(-8), BigInteger.ONE),
            pkcsDecryptor(), "invalid scrypt parameters");
        assertRejected(withScryptCost(encInfo, BigInteger.ONE.shiftLeft(31), BigInteger.valueOf(8), BigInteger.ONE),
            pkcsDecryptor(), "invalid scrypt parameters");
    }

    @Test
    public void testScryptParallelizationBound()
        throws Exception
    {
        // scrypt also allocates ~128 * r * p bytes for its B array, so the parallelization
        // parameter p is held to the same memory budget as N. A genuine key with p exactly at
        // the bound (128 * r * p = 1 MiB) still decrypts, one byte less of budget refuses it.
        PKCS8EncryptedPrivateKeyInfo encInfo = scryptEncrypted(16, 8, 1024);

        String old = setProperty(PBE_MAX_SCRYPT_MEMORY, Integer.toString(1024 * 1024));
        try
        {
            assertDecrypts(encInfo, pkcsDecryptor());

            System.setProperty(PBE_MAX_SCRYPT_MEMORY, Integer.toString(1024 * 1024 - 1));

            assertRejected(encInfo, pkcsDecryptor(), "scrypt cost parameters require more than 1048575 bytes");
        }
        finally
        {
            restoreProperty(PBE_MAX_SCRYPT_MEMORY, old);
        }
    }

    @Test
    public void testScryptParallelizationDefaultBound()
        throws Exception
    {
        // N = 16, r = 8, p = 2^21 declares 2 GiB for the B array, above the 1 GiB default bound
        PKCS8EncryptedPrivateKeyInfo encInfo = withScryptCost(scryptEncrypted(16, 8, 1),
            BigInteger.valueOf(16), BigInteger.valueOf(8), BigInteger.ONE.shiftLeft(21));

        assertRejected(encInfo, pkcsDecryptor(), "scrypt cost parameters require more than 1073741824 bytes");
    }

    @Test
    public void testScryptParallelizationEngineCeiling()
        throws Exception
    {
        // attacker-crafted scrypt parameters: tiny N, but p at the engine's ceiling for r = 1
        // (Integer.MAX_VALUE / 1024), which needs 128 * r * p = 256 MiB for the B array alone.
        // With a 64 MiB budget this has to be refused before any allocation is attempted.
        PKCS8EncryptedPrivateKeyInfo encInfo = withScryptCost(scryptEncrypted(16, 8, 1),
            BigInteger.valueOf(2), BigInteger.ONE, BigInteger.valueOf(Integer.MAX_VALUE / 1024));

        String old = setProperty(PBE_MAX_SCRYPT_MEMORY, Integer.toString(64 * 1024 * 1024));
        try
        {
            assertRejected(encInfo, pkcsDecryptor(), "scrypt cost parameters require more than 67108864 bytes");
        }
        finally
        {
            restoreProperty(PBE_MAX_SCRYPT_MEMORY, old);
        }
    }

    @Test
    public void testScryptDodgyParallelizationParameter()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = scryptEncrypted(16, 8, 1);

        assertRejected(withScryptCost(encInfo, BigInteger.valueOf(16), BigInteger.valueOf(8), BigInteger.ZERO),
            pkcsDecryptor(), "invalid scrypt parameters");
        assertRejected(withScryptCost(encInfo, BigInteger.valueOf(16), BigInteger.valueOf(8), BigInteger.valueOf(-1)),
            pkcsDecryptor(), "invalid scrypt parameters");
        assertRejected(withScryptCost(encInfo, BigInteger.valueOf(16), BigInteger.valueOf(8), BigInteger.ONE.shiftLeft(31)),
            pkcsDecryptor(), "invalid scrypt parameters");
        // does not fit in an int, so would otherwise be silently truncated by intValue()
        assertRejected(withScryptCost(encInfo, BigInteger.valueOf(16), BigInteger.valueOf(8), BigInteger.ONE.shiftLeft(32).add(BigInteger.ONE)),
            pkcsDecryptor(), "invalid scrypt parameters");
    }

    //
    // JcePKCSPBEInputDecryptorProviderBuilder - PKCS#5 v1.5 PBES1
    //

    @Test
    public void testPbes1IterationCountBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = pbes1Encrypted(PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC, ITERATION_COUNT);

        assertDecrypts(encInfo, pkcsDecryptor());

        String old = setProperty(PBE_MAX_ITERATION_COUNT, Integer.toString(ITERATION_COUNT));
        try
        {
            assertDecrypts(encInfo, pkcsDecryptor());

            System.setProperty(PBE_MAX_ITERATION_COUNT, Integer.toString(ITERATION_COUNT - 1));

            assertRejected(encInfo, pkcsDecryptor(),
                "iteration count (" + ITERATION_COUNT + ") greater than " + (ITERATION_COUNT - 1));
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    @Test
    public void testPbes1IterationCountDefaultBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = pbes1Encrypted(PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC, ITERATION_COUNT);

        assertRejected(withPbes1IterationCount(encInfo, BigInteger.valueOf(10000001)), pkcsDecryptor(),
            "iteration count (10000001) greater than 10000000");
        assertRejected(withPbes1IterationCount(encInfo, BigInteger.ONE.shiftLeft(31)), pkcsDecryptor(),
            "invalid iteration count");
    }

    //
    // JcePKCSPBEInputDecryptorProviderBuilder - PKCS#12 PBE
    //

    @Test
    public void testPKCS12PbeIterationCountDefaultBound()
        throws Exception
    {
        // attacker-crafted pbeWithSHAAnd3-KeyTripleDES-CBC container: the PKCS#12 KDF iteration count
        // travels unauthenticated, so one above the default bound must be refused up front.
        assertRejected(pkcs12PbeContainer(BigInteger.valueOf(10000001)), pkcsDecryptor(),
            "iteration count (10000001) greater than 10000000");

        // a count of 2^31 or more must be refused rather than truncated to a negative, zero-round derivation.
        assertRejected(pkcs12PbeContainer(BigInteger.ONE.shiftLeft(31)), pkcsDecryptor(),
            "invalid iteration count");
    }

    @Test
    public void testPKCS12PbeIterationCountBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = pkcs12PbeContainer(BigInteger.valueOf(ITERATION_COUNT));

        String old = setProperty(PBE_MAX_ITERATION_COUNT, Integer.toString(ITERATION_COUNT - 1));
        try
        {
            assertRejected(encInfo, pkcsDecryptor(),
                "iteration count (" + ITERATION_COUNT + ") greater than " + (ITERATION_COUNT - 1));
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    //
    // JceOpenSSLPKCS8DecryptorProviderBuilder - PBES2 / PBKDF2 and PKCS#5 v1.5 PBES1
    //

    @Test
    public void testOpenSslPbkdf2IterationCountBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = pbkdf2Encrypted(null);

        assertDecrypts(encInfo, openSslDecryptor());

        String old = setProperty(PBE_MAX_ITERATION_COUNT, Integer.toString(ITERATION_COUNT));
        try
        {
            assertDecrypts(encInfo, openSslDecryptor());

            System.setProperty(PBE_MAX_ITERATION_COUNT, "1");

            assertRejected(encInfo, openSslDecryptor(), "iteration count (" + ITERATION_COUNT + ") greater than 1");
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    @Test
    public void testOpenSslPbkdf2IterationCountDefaultBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = pbkdf2Encrypted(null);

        assertRejected(withPbkdf2IterationCount(encInfo, BigInteger.valueOf(10000001)), openSslDecryptor(),
            "iteration count (10000001) greater than 10000000");
        assertRejected(withPbkdf2IterationCount(encInfo, BigInteger.ONE.shiftLeft(31)), openSslDecryptor(),
            "invalid iteration count");
        assertRejected(withPbkdf2IterationCount(encInfo, BigInteger.valueOf(-1)), openSslDecryptor(),
            "invalid iteration count");
    }

    @Test
    public void testOpenSslPbes1IterationCountBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = pbes1Encrypted(PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC, ITERATION_COUNT);

        String old = setProperty(PBE_MAX_ITERATION_COUNT, Integer.toString(ITERATION_COUNT - 1));
        try
        {
            assertRejected(encInfo, openSslDecryptor(),
                "iteration count (" + ITERATION_COUNT + ") greater than " + (ITERATION_COUNT - 1));
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }

        assertRejected(withPbes1IterationCount(encInfo, BigInteger.valueOf(10000001)), openSslDecryptor(),
            "iteration count (10000001) greater than 10000000");
    }

    //
    // JceOpenSSLPKCS8DecryptorProviderBuilder - PKCS#12 PBE
    //

    @Test
    public void testOpenSslPKCS12PbeIterationCountDefaultBound()
        throws Exception
    {
        // attacker-crafted pbeWithSHAAnd3-KeyTripleDES-CBC container: the PKCS#12 KDF iteration count
        // travels unauthenticated, so one above the default bound must be refused before the derivation.
        assertRejected(pkcs12PbeContainer(BigInteger.valueOf(10000001)), openSslDecryptor(),
            "iteration count (10000001) greater than 10000000");
        assertRejected(pkcs12PbeContainer(BigInteger.ONE.shiftLeft(31)), openSslDecryptor(),
            "invalid iteration count");
    }

    @Test
    public void testOpenSslPKCS12PbeIterationCountBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = pkcs12PbeContainer(BigInteger.valueOf(ITERATION_COUNT));

        String old = setProperty(PBE_MAX_ITERATION_COUNT, Integer.toString(ITERATION_COUNT - 1));
        try
        {
            assertRejected(encInfo, openSslDecryptor(),
                "iteration count (" + ITERATION_COUNT + ") greater than " + (ITERATION_COUNT - 1));
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }
}
