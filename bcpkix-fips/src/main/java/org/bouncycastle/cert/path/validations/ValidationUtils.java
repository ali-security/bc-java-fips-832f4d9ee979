package org.bouncycastle.cert.path.validations;

import org.bouncycastle.cert.X500NameUtils;
import org.bouncycastle.cert.X509CertificateHolder;

class ValidationUtils
{
    static boolean isSelfIssued(X509CertificateHolder cert)
    {
        return X500NameUtils.areEqual(cert.getSubject(), cert.getIssuer());
    }
}
