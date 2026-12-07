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

#include "keyple/card/calypso/crypto/pki/CalypsoCaCertificateV1Adapter.hpp"

#include <memory>
#include <sstream>
#include <vector>

#include "keyple/card/calypso/crypto/pki/CalypsoCaCertificateV1Constants.hpp"
#include "keyple/card/calypso/crypto/pki/CertificateUtils.hpp"
#include "keyple/card/calypso/crypto/pki/PkiExtensionService.hpp"
#include "keyple/core/util/HexUtil.hpp"
#include "keypop/calypso/crypto/asymmetric/AsymmetricCryptoException.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/CertificateValidationException.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::core::util::HexUtil;
using keypop::calypso::crypto::asymmetric::AsymmetricCryptoException;
using keypop::calypso::crypto::asymmetric::certificate::
    CertificateValidationException;

using Constants = CalypsoCaCertificateV1Constants;

namespace {

/**
 * Reads a 4-byte big-endian unsigned integer.
 */
uint64_t
readUInt32(const std::vector<std::uint8_t>& data, const size_t offset)
{
    return (static_cast<uint64_t>(data[offset]) << 24)
           | (static_cast<uint64_t>(data[offset + 1]) << 16)
           | (static_cast<uint64_t>(data[offset + 2]) << 8)
           | static_cast<uint64_t>(data[offset + 3]);
}

} /* namespace */

CalypsoCaCertificateV1Adapter::CalypsoCaCertificateV1Adapter(
    const std::vector<std::uint8_t>& cardOutputData)
: mCertificateRawData(cardOutputData)
, mCaTargetKeyReference(Constants::KEY_REFERENCE_SIZE)
, mStartDate(0)
, mCaScope(0)
, mEndDate(0)
, mIsAidCheckRequested(false)
, mIsAidTruncated(false)
, mIsCardCertificatesAuthenticationAllowed(false)
, mIsCaCertificatesAuthenticationAllowed(false)
{
    /* Extract issuer key reference */
    const auto begin
        = mCertificateRawData.begin() + Constants::ISSUER_KEY_REFERENCE_OFFSET;
    mIssuerKeyReference.assign(begin, begin + Constants::KEY_REFERENCE_SIZE);
}

const std::vector<std::uint8_t>&
CalypsoCaCertificateV1Adapter::getIssuerPublicKeyReference() const
{
    return mIssuerKeyReference;
}

std::shared_ptr<CaCertificateContentSpi>
CalypsoCaCertificateV1Adapter::checkCertificateAndGetContent(
    std::shared_ptr<CaCertificateContentSpi> issuerCertificateContent)
{
    /* Check if issuer is allowed to authenticate this certificate */
    if (!issuerCertificateContent->isCaCertificatesAuthenticationAllowed()) {
        throw CertificateValidationException(
            "Parent certificate '"
            + HexUtil::toHex(issuerCertificateContent->getPublicKeyReference())
            + "' not allowed to authenticate a CA certificate");
    }

    const auto issuerPublicKey = std::dynamic_pointer_cast<RsaPublicKey>(
        issuerCertificateContent->getPublicKey());
    if (issuerPublicKey == nullptr) {
        throw AsymmetricCryptoException(
            "Parent certificate public key is not an RSA public key");
    }

    const std::vector<std::uint8_t> recoveredData
        = CertificateUtils::checkCertificateSignatureAndRecoverData(
            mCertificateRawData, *issuerPublicKey);

    parseContent(recoveredData);

    checkCaScope();
    checkDates();

    if (!CertificateUtils::isAidValidForIssuer(
            mAid, issuerCertificateContent)) {
        throw CertificateValidationException(
            "Certificate AID mismatch parent certificate AID");
    }

    return shared_from_this();
}

void
CalypsoCaCertificateV1Adapter::parseContent(
    const std::vector<std::uint8_t>& recoveredData)
{
    size_t position = Constants::TARGET_KEY_REFERENCE_OFFSET;

    /* Target key reference */
    mCaTargetKeyReference.assign(
        mCertificateRawData.begin() + position,
        mCertificateRawData.begin() + position + Constants::KEY_REFERENCE_SIZE);
    position += Constants::KEY_REFERENCE_SIZE;

    /* Start date */
    mStartDate = readUInt32(mCertificateRawData, position);
    position += Constants::VALIDITY_DATE_SIZE;

    /* Skip RFU1 */
    position += Constants::RFU1_SIZE;

    /* CaRights */
    const std::uint8_t caRights = mCertificateRawData[position++];
    /* true if b3 == 0 */
    mIsCardCertificatesAuthenticationAllowed = (caRights & 4) == 0;
    /* true if b0 == 0 */
    mIsCaCertificatesAuthenticationAllowed = (caRights & 1) == 0;

    /* CaScope */
    mCaScope = mCertificateRawData[position++];

    /* End date */
    mEndDate = readUInt32(mCertificateRawData, position);
    position += Constants::VALIDITY_DATE_SIZE;

    /* Check AID target size and create the expected caTargetAidValue */
    const std::uint8_t caTargetAidSize = mCertificateRawData[position++];
    if (caTargetAidSize == 0xFF) {
        /* No AID */
        mAid.clear();
        mIsAidCheckRequested = false;
        position += Constants::AID_SIZE_MAX;
    } else if (
        caTargetAidSize >= Constants::AID_SIZE_MIN
        && caTargetAidSize <= Constants::AID_SIZE_MAX) {
        mAid.assign(
            mCertificateRawData.begin() + position,
            mCertificateRawData.begin() + position + caTargetAidSize);
        mIsAidCheckRequested = true;
        /* Move position after reading AID */
        position += Constants::AID_SIZE_MAX;
    } else {
        throw CertificateValidationException(
            "Invalid CA target AID size. Expected to be in range [5..16], but "
            "got "
            + std::to_string(caTargetAidSize));
    }

    /* Determine if the AID is truncated analyzing the CA operating mode */
    const std::uint8_t caOperatingMode = mCertificateRawData[position++];
    mIsAidTruncated = (caOperatingMode & 1) == 1; /* true if b0 == 1 */

    /* Skip RFU2 */
    position += Constants::RFU2_SIZE;

    /* Public key header */
    const auto caPublicKeyHeaderBegin = mCertificateRawData.begin() + position;

    /* Combines the recovered data and the header transmitted in clear to
     * create the CA public key */
    std::vector<std::uint8_t> caPublicKeyModulus(
        caPublicKeyHeaderBegin,
        caPublicKeyHeaderBegin + Constants::PUBLIC_KEY_HEADER_SIZE);
    caPublicKeyModulus.insert(
        caPublicKeyModulus.end(), recoveredData.begin(), recoveredData.end());

    mCaPublicKey
        = CertificateUtils::generateRSAPublicKeyFromModulus(caPublicKeyModulus);
}

void
CalypsoCaCertificateV1Adapter::checkCaScope() const
{
    switch (mCaScope) {
    case 0x00:
        if (PkiExtensionService::getInstance()->isTestMode()) {
            throw CertificateValidationException(
                "Production certificate not allowed in test context");
        }
        break;
    case 0x01:
        if (!PkiExtensionService::getInstance()->isTestMode()) {
            throw CertificateValidationException(
                "Test certificate not allowed in production context");
        }
        break;
    case 0xFF:
        /* Allowed in all contexts */
        break;
    default:
        throw CertificateValidationException(
            "Invalid certificate scope: " + HexUtil::toHex(mCaScope));
    }
}

void
CalypsoCaCertificateV1Adapter::checkDates() const
{
    const uint64_t currentDate = CertificateUtils::getCurrentDateAsBcdLong();

    if (mStartDate != 0 && currentDate < mStartDate) {
        throw CertificateValidationException(
            "Certificate not yet valid. Start date: "
            + HexUtil::toHex(mStartDate));
    }

    if (mEndDate != 0 && currentDate > mEndDate) {
        mLogger->warn(
            "Certificate expired [endDate=%]\n", HexUtil::toHex(mEndDate));
    }
}

const std::shared_ptr<PublicKey>
CalypsoCaCertificateV1Adapter::getPublicKey() const
{
    return mCaPublicKey;
}

const std::vector<std::uint8_t>&
CalypsoCaCertificateV1Adapter::getPublicKeyReference() const
{
    return mCaTargetKeyReference;
}

uint64_t
CalypsoCaCertificateV1Adapter::getStartDate() const
{
    return mStartDate;
}

uint64_t
CalypsoCaCertificateV1Adapter::getEndDate() const
{
    return mEndDate;
}

bool
CalypsoCaCertificateV1Adapter::isAidCheckRequested() const
{
    return mIsAidCheckRequested;
}

bool
CalypsoCaCertificateV1Adapter::isAidTruncated() const
{
    return mIsAidTruncated;
}

const std::vector<std::uint8_t>&
CalypsoCaCertificateV1Adapter::getAid() const
{
    return mAid;
}

bool
CalypsoCaCertificateV1Adapter::isCaCertificatesAuthenticationAllowed() const
{
    return mIsCaCertificatesAuthenticationAllowed;
}

bool
CalypsoCaCertificateV1Adapter::isCardCertificatesAuthenticationAllowed() const
{
    return mIsCardCertificatesAuthenticationAllowed;
}

std::ostream&
operator<<(std::ostream& os, const CalypsoCaCertificateV1Adapter& ca)
{
    os << "CalypsoCaCertificateV1Adapter {"
       << "caScope = " << HexUtil::toHex(ca.mCaScope) << ", "
       << "issuerKeyReference = " << HexUtil::toHex(ca.mIssuerKeyReference)
       << ", "
       << "caTargetKeyReference = " << HexUtil::toHex(ca.mCaTargetKeyReference)
       << ", "
       << "startDate = " << HexUtil::toHex(ca.mStartDate) << ", "
       << "endDate = " << HexUtil::toHex(ca.mEndDate) << ", "
       << "aid = " << HexUtil::toHex(ca.mAid) << ", "
       << "isAidTruncated = " << ca.mIsAidTruncated << ", "
       << "isCardCertificatesAuthenticationAllowed = "
       << ca.mIsCardCertificatesAuthenticationAllowed << ", "
       << "isCaCertificatesAuthenticationAllowed = "
       << ca.mIsCaCertificatesAuthenticationAllowed << "}";

    return os;
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
