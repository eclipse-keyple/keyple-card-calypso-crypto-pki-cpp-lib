/******************************************************************************
 * Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
 *                                                                            *
 * See the NOTICE file(s) distributed with this work for additional           *
 * information regarding copyright ownership.                                 *
 *                                                                            *
 * This program and the accompanying materials are made available under the   *
 * terms of the Eclipse Public License 2.0 which is available at              *
 * http://www.eclipse.org/legal/epl-2.0                                       *
 *                                                                            *
 * SPDX-License-Identifier: EPL-2.0                                           *
 ******************************************************************************/

#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include "keyple/card/calypso/crypto/pki/KeypleCardCalypsoCryptoPkiExport.hpp"
#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateContentSpi.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::card::calypso::crypto::pki::cpp::RsaPublicKey;
using keypop::calypso::crypto::asymmetric::certificate::spi::
    CaCertificateContentSpi;

/**
 * Provides utility methods for field format and cryptographic operations.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API CertificateUtils final {
public:
    /**
     * Ensures that the provided key is a valid RSA 2048 bits public key with
     * a public exponent equal to 65537, throwing appropriate exceptions if
     * not.
     *
     * @param rsaPublicKey The key to check.
     * @throw IllegalArgumentException if the provided key is not a 2048-bit
     * RSA key, or has a public exponent different from 65537.
     * @since 0.1.0
     */
    static void checkRSA2048PublicKey(const RsaPublicKey& rsaPublicKey);

    /**
     * Creates a 2048 bits RsaPublicKey with a public exponent equal to 65537
     * from the provided modulus value.
     *
     * @param modulus A 256-byte byte array representing the modulus value.
     * @return A non-null RsaPublicKey instance.
     * @throw AsymmetricCryptoException if the provided modulus is invalid.
     * @since 0.1.0
     */
    static std::shared_ptr<RsaPublicKey>
    generateRSAPublicKeyFromModulus(const std::vector<std::uint8_t>& modulus);

    /**
     * Validates the signature of the provided certificate using the public
     * key from the issuer's certificate content and recovers the message data
     * embedded within the signature according to the ISO/IEC 9796-2 scheme 2
     * (SHA-256, no salt, implicit trailer).
     *
     * <p>The signature to be verified is expected to be occupying the last
     * 256 bytes of the certificate array. The bytes preceding the signature
     * are the non-recoverable part of the signed message.
     *
     * <p>If the signature is successfully verified, the method returns the
     * recovered message data; if the signature verification fails, it throws
     * a CertificateValidationException.
     *
     * <p>C++ specific: the ISO/IEC 9796-2 signature scheme is implemented by
     * this library, only the underlying primitives (RSA public operation,
     * SHA-256) being provided by the Botan cryptographic library. This avoids
     * depending on Botan's ISO/IEC 9796-2 module, which is deprecated (and was
     * flawed before Botan 3.13), and allows building with Botan 2 or 3.
     *
     * @param certificate The byte array containing the certificate data along
     * with the signature.
     * @param issuerPublicKey The issuer public key.
     * @return A byte array containing the recovered message data if the
     * signature is valid.
     * @throw AsymmetricCryptoException If there is an issue with the
     * cryptographic operations or if the signature structure is invalid.
     * @throw CertificateValidationException If the signature verification
     * fails.
     * @since 0.1.0
     */
    static const std::vector<std::uint8_t> checkCertificateSignatureAndRecoverData(
        const std::vector<std::uint8_t>& certificate,
        const RsaPublicKey& issuerPublicKey);

    /**
     * Retrieves the current date and converts it into a BCD (Binary-Coded
     * Decimal) format.
     *
     * <p>This method uses the system's current local date, and formats it
     * into a long value in BCD format, where the year occupies the highest 16
     * bits, the month the next 8 bits, and the day the lowest 8 bits. The
     * resulting BCD format is 0xYYYYMMDD, where YYYY represents the four-digit
     * year, MM the two-digit month, and DD the two-digit day.
     *
     * @return The current date in long format as BCD representing 0xYYYYMMDD.
     * @since 0.1.0
     */
    static std::uint64_t getCurrentDateAsBcdLong();

    /**
     * Converts the provided date into a long. It is in BCD format 0xYYYYMMDD,
     * where YYYY represents the four-digit year, MM the two-digit month, and
     * DD the two-digit day.
     *
     * @param year The year (0-9999).
     * @param month The month (1-99).
     * @param day The day (1-99).
     * @return A long in BCD format.
     * @since 0.1.0
     */
    static std::uint64_t convertDateToBcdLong(int year, int month, int day);

    /**
     * Checks if the provided AID is consistent with the AID of the issuer
     * certificate.
     *
     * @param aid The AID to check.
     * @param issuerCertificateContent The issuer certificate content.
     * @return true if the AID is valid for the issuer.
     * @since 0.1.0
     */
    static bool isAidValidForIssuer(
        const std::vector<std::uint8_t>& aid,
        const std::shared_ptr<CaCertificateContentSpi>
            issuerCertificateContent);

private:
    /**
     * Private constructor
     */
    CertificateUtils() = delete;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
