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

#include "keyple/card/calypso/crypto/pki/CertificateUtils.hpp"

#include <algorithm>
#include <ctime>
#include <exception>
#include <memory>
#include <string>
#include <vector>

#include "botan/bigint.h"
#include "botan/hash.h"
#include "botan/numthry.h"
#include "compat/BotanCompat.hpp"
#include "keyple/core/util/cpp/exception/IllegalArgumentException.hpp"
#include "keypop/calypso/crypto/asymmetric/AsymmetricCryptoException.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/CertificateValidationException.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::core::util::cpp::exception::IllegalArgumentException;
using keypop::calypso::crypto::asymmetric::AsymmetricCryptoException;
using keypop::calypso::crypto::asymmetric::certificate::
    CertificateValidationException;

namespace {

/**
 * Size of the RSA signature placed at the end of the certificates.
 */
const size_t RSA_SIGNATURE_SIZE = 256;

/**
 * Expected size of the RSA keys.
 */
const size_t RSA_KEY_BITS = 2048;

/**
 * Public exponent of the RSA keys (65537), as an unsigned big-endian byte
 * array.
 */
const std::vector<std::uint8_t> RSA_PUBLIC_EXPONENT = {0x01, 0x00, 0x01};

/**
 * Hash function used by the signature scheme.
 */
const char* const HASH_FUNCTION = "SHA-256";

/**
 * ISO/IEC 9796-2 implicit trailer field.
 */
const std::uint8_t ISO9796_2_IMPLICIT_TRAILER = 0xBC;

/**
 * Applies the MGF1 mask generation function (ISO/IEC 9796-2, PKCS#1).
 */
std::vector<std::uint8_t>
mgf1(
    Botan::HashFunction& hash,
    const std::uint8_t* seed,
    const size_t seedLength,
    const size_t maskLength)
{
    std::vector<std::uint8_t> mask;
    mask.reserve(maskLength);

    uint32_t counter = 0;
    while (mask.size() < maskLength) {
        hash.update(seed, seedLength);
        hash.update_be(counter);
        const std::vector<std::uint8_t> buffer = hash.final_stdvec();
        const size_t length = std::min(buffer.size(), maskLength - mask.size());
        mask.insert(mask.end(), buffer.begin(), buffer.begin() + length);
        ++counter;
    }

    return mask;
}

/**
 * Compares two byte arrays of the same length in constant time.
 */
bool
isEqualConstantTime(const std::uint8_t* a, const std::uint8_t* b, const size_t length)
{
    std::uint8_t difference = 0;
    for (size_t i = 0; i < length; i++) {
        difference |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    return difference == 0;
}

/**
 * Verifies an ISO/IEC 9796-2 signature scheme 2 (also known as "ISO 9796-2
 * PSS") with partial message recovery, using SHA-256, no salt and an implicit
 * trailer field (same scheme as the BouncyCastle ISO9796d2PSSSigner used by
 * the Java implementation), and returns the recovered message part.
 *
 * <p>Steps:
 * <ol>
 * <li>RSA public operation: the signature representative is
 * signature^e mod n, encoded on (modulus bits - 1) bits.
 * <li>Structural decoding: implicit trailer (0xBC), hash H, data block
 * DB = maskedDB xor MGF1(H), padding (0x00...0x01) followed by the recoverable
 * message part M1.
 * <li>Verification: H must be equal to SHA-256(C || M1 || SHA-256(M2)), C
 * being the bit length of M1 encoded on 8 bytes and M2 the non-recoverable
 * message part.
 * </ol>
 *
 * @param n The RSA modulus.
 * @param e The RSA public exponent.
 * @param signature The signature.
 * @param nonRecoverableMessage The non-recoverable message part (M2).
 * @return The recovered message part (M1).
 * @throw AsymmetricCryptoException If the signature structure is invalid.
 * @throw CertificateValidationException If the signature verification fails.
 */
std::vector<std::uint8_t>
verifyIso9796d2Scheme2AndRecoverMessage(
    const Botan::BigInt& n,
    const Botan::BigInt& e,
    const std::vector<std::uint8_t>& signature,
    const std::vector<std::uint8_t>& nonRecoverableMessage)
{
    /* 1. RSA public operation */
    const Botan::BigInt s = botancompat::toBigInt(signature);
    if (n.is_zero() || s.is_zero() || s >= n) {
        throw AsymmetricCryptoException("Signature value out of range");
    }

    const size_t keyBits = n.bits() - 1;
    const size_t keyBytes = (keyBits + 7) / 8;
    const size_t topBits = 8 * keyBytes - keyBits;

    const Botan::BigInt representative = Botan::power_mod(s, e, n);
    if (representative.bytes() > keyBytes) {
        throw AsymmetricCryptoException("Invalid signature representative");
    }
    std::vector<std::uint8_t> coded = botancompat::toBytes(representative, keyBytes);

    /* 2. Structural decoding */
    const std::unique_ptr<Botan::HashFunction> hash(
        Botan::HashFunction::create_or_throw(HASH_FUNCTION));
    const size_t hashLength = hash->output_length();

    if (coded.size() <= hashLength + 1) {
        throw AsymmetricCryptoException("Invalid signature length");
    }

    /* Implicit trailer */
    if (coded.back() != ISO9796_2_IMPLICIT_TRAILER) {
        throw AsymmetricCryptoException("Invalid signature trailer");
    }

    /* The unused leftmost bits of the representative must be zero */
    if (topBits > 0 && (coded[0] >> (8 - topBits)) != 0) {
        throw AsymmetricCryptoException("Invalid signature representative");
    }

    /* Hash H and data block DB = maskedDB xor MGF1(H) */
    const size_t dbLength = coded.size() - hashLength - 1;
    const std::vector<std::uint8_t> h(
        coded.begin() + dbLength, coded.begin() + dbLength + hashLength);
    const std::vector<std::uint8_t> mask
        = mgf1(*hash, h.data(), hashLength, dbLength);
    for (size_t i = 0; i < dbLength; i++) {
        coded[i] ^= mask[i];
    }
    coded[0] &= static_cast<std::uint8_t>(0xFF >> topBits);

    /* Padding (0x00...0x01) */
    size_t offset = 0;
    while (offset < dbLength && coded[offset] == 0x00) {
        offset++;
    }
    if (offset >= dbLength || coded[offset] != 0x01) {
        throw AsymmetricCryptoException(
            "Invalid signature padding: no delimiter found");
    }
    offset++;

    /* No salt: the recoverable message spans until the hash */
    std::vector<std::uint8_t> recoverableMessage(
        coded.begin() + offset, coded.begin() + dbLength);

    /* 3. Verification: H' = SHA-256(C || M1 || SHA-256(M2)) */
    hash->update(nonRecoverableMessage.data(), nonRecoverableMessage.size());
    const std::vector<std::uint8_t> nonRecoverableMessageHash = hash->final_stdvec();

    hash->update_be(static_cast<uint64_t>(recoverableMessage.size()) * 8);
    hash->update(recoverableMessage.data(), recoverableMessage.size());
    hash->update(
        nonRecoverableMessageHash.data(), nonRecoverableMessageHash.size());
    const std::vector<std::uint8_t> computedHash = hash->final_stdvec();

    if (!isEqualConstantTime(h.data(), computedHash.data(), hashLength)) {
        throw CertificateValidationException(
            "Challenge PSS certificate verification failed");
    }

    return recoverableMessage;
}

} /* namespace */

void
CertificateUtils::checkRSA2048PublicKey(const RsaPublicKey& rsaPublicKey)
{
    /* Check for 2048 bits length */
    if (botancompat::toBigInt(rsaPublicKey.getModulus()).bits()
        != RSA_KEY_BITS) {
        throw IllegalArgumentException("Public key must be 2048 bits");
    }

    /* Check for public exponent 65537 */
    if (botancompat::toBigInt(rsaPublicKey.getPublicExponent())
        != botancompat::toBigInt(RSA_PUBLIC_EXPONENT)) {
        throw IllegalArgumentException("Public key's exponent must be 65537");
    }
}

std::shared_ptr<RsaPublicKey>
CertificateUtils::generateRSAPublicKeyFromModulus(
    const std::vector<std::uint8_t>& modulus)
{
    if (botancompat::toBigInt(modulus).is_zero()) {
        throw AsymmetricCryptoException("Invalid RSA public key modulus");
    }

    /* Define public exponent (65537) */
    return std::make_shared<RsaPublicKey>(modulus, RSA_PUBLIC_EXPONENT);
}

const std::vector<std::uint8_t>
CertificateUtils::checkCertificateSignatureAndRecoverData(
    const std::vector<std::uint8_t>& certificate,
    const RsaPublicKey& issuerPublicKey)
{
    if (certificate.size() < RSA_SIGNATURE_SIZE) {
        throw AsymmetricCryptoException(
            "Certificate too short to contain a signature");
    }

    /* The signature occupies the last 256 bytes of the certificate, the
     * preceding data being the non-recoverable message part */
    const auto signatureOffset = certificate.end() - RSA_SIGNATURE_SIZE;
    const std::vector<std::uint8_t> signature(signatureOffset, certificate.end());
    const std::vector<std::uint8_t> nonRecoverableMessage(
        certificate.begin(), signatureOffset);

    try {
        return verifyIso9796d2Scheme2AndRecoverMessage(
            botancompat::toBigInt(issuerPublicKey.getModulus()),
            botancompat::toBigInt(issuerPublicKey.getPublicExponent()),
            signature,
            nonRecoverableMessage);

    } catch (const AsymmetricCryptoException&) {
        throw;
    } catch (const CertificateValidationException&) {
        throw;
    } catch (const std::exception& e) {
        throw AsymmetricCryptoException(
            e.what(), std::make_shared<std::exception>(e));
    }
}

uint64_t
CertificateUtils::getCurrentDateAsBcdLong()
{
    const std::time_t now = std::time(nullptr);
    std::tm localTime = {};
#if defined(_WIN32)
    localtime_s(&localTime, &now);
#else
    localtime_r(&now, &localTime);
#endif

    return convertDateToBcdLong(
        localTime.tm_year + 1900, localTime.tm_mon + 1, localTime.tm_mday);
}

uint64_t
CertificateUtils::convertDateToBcdLong(
    const int year, const int month, const int day)
{
    const uint64_t bcdYear = (static_cast<uint64_t>(year / 1000) << 12)
                             | (static_cast<uint64_t>(year / 100 % 10) << 8)
                             | (static_cast<uint64_t>(year % 100 / 10) << 4)
                             | static_cast<uint64_t>(year % 10);
    const uint64_t bcdMonth = (static_cast<uint64_t>(month / 10) << 4)
                              | static_cast<uint64_t>(month % 10);
    const uint64_t bcdDay = (static_cast<uint64_t>(day / 10) << 4)
                            | static_cast<uint64_t>(day % 10);

    return (bcdYear << 16) | (bcdMonth << 8) | bcdDay;
}

bool
CertificateUtils::isAidValidForIssuer(
    const std::vector<std::uint8_t>& aid,
    const std::shared_ptr<CaCertificateContentSpi> issuerCertificateContent)
{
    if (!issuerCertificateContent->isAidCheckRequested()) {
        return true;
    }

    const std::vector<std::uint8_t>& issuerAid = issuerCertificateContent->getAid();

    bool isAidValid = true;

    if (issuerCertificateContent->isAidTruncated()) {
        if (aid.size() < issuerAid.size()
            || !std::equal(issuerAid.begin(), issuerAid.end(), aid.begin())) {
            isAidValid = false;
        }
    } else {
        if (aid != issuerAid) {
            isAidValid = false;
        }
    }

    return isAidValid;
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
