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

#include "keyple/card/calypso/crypto/pki/CalypsoCardCertificateV1Adapter.hpp"

#include <memory>
#include <string>
#include <vector>

#include "keyple/card/calypso/crypto/pki/CalypsoCardCertificateV1Constants.hpp"
#include "keyple/card/calypso/crypto/pki/CardPublicKeyAdapter.hpp"
#include "keyple/card/calypso/crypto/pki/CertificateUtils.hpp"
#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"
#include "keyple/core/util/HexUtil.hpp"
#include "keyple/core/util/cpp/exception/IllegalArgumentException.hpp"
#include "keypop/calypso/crypto/asymmetric/AsymmetricCryptoException.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/CertificateValidationException.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::card::calypso::crypto::pki::cpp::RsaPublicKey;
using keyple::core::util::HexUtil;
using keyple::core::util::cpp::exception::IllegalArgumentException;
using keypop::calypso::crypto::asymmetric::AsymmetricCryptoException;
using keypop::calypso::crypto::asymmetric::certificate::
    CertificateValidationException;

using Constants = CalypsoCardCertificateV1Constants;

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

CalypsoCardCertificateV1Adapter::CalypsoCardCertificateV1Adapter(
    const std::vector<std::uint8_t>& cardOutputData)
: mCertificateRawData(cardOutputData)
, mStartDate(0)
, mEndDate(0)
{
    size_t position = Constants::ISSUER_KEY_REFERENCE_OFFSET;

    /* Extract issuer key reference */
    mIssuerKeyReference.assign(
        mCertificateRawData.begin() + position,
        mCertificateRawData.begin() + position + Constants::KEY_REFERENCE_SIZE);
    position += Constants::KEY_REFERENCE_SIZE;

    /* Extract AID */
    const std::uint8_t cardAidSize = mCertificateRawData[position++];
    if (cardAidSize >= Constants::AID_SIZE_MIN
        && cardAidSize <= Constants::AID_SIZE_MAX) {
        mCardAid.assign(
            mCertificateRawData.begin() + position,
            mCertificateRawData.begin() + position + cardAidSize);
        /* Move position after reading AID */
        position += Constants::AID_SIZE_MAX;
    } else {
        throw IllegalArgumentException(
            "Invalid card AID size. Expected to be in range [5..16], but got "
            + std::to_string(cardAidSize));
    }

    /* Extract serial number */
    mCardSerialNumber.assign(
        mCertificateRawData.begin() + position,
        mCertificateRawData.begin() + position
            + Constants::CARD_SERIAL_NUMBER_SIZE);
}

const std::vector<std::uint8_t>&
CalypsoCardCertificateV1Adapter::getIssuerPublicKeyReference() const
{
    return mIssuerKeyReference;
}

const std::vector<std::uint8_t>&
CalypsoCardCertificateV1Adapter::getCardAid() const
{
    return mCardAid;
}

const std::vector<std::uint8_t>&
CalypsoCardCertificateV1Adapter::getCardSerialNumber() const
{
    return mCardSerialNumber;
}

const std::shared_ptr<CardPublicKeySpi>
CalypsoCardCertificateV1Adapter::checkCertificateAndGetPublicKey(
    const std::shared_ptr<CaCertificateContentSpi> issuerCertificateContent)
{
    /* Check if issuer is allowed to authenticate this certificate */
    if (!issuerCertificateContent->isCardCertificatesAuthenticationAllowed()) {
        throw CertificateValidationException(
            "Parent certificate '"
            + HexUtil::toHex(issuerCertificateContent->getPublicKeyReference())
            + "' is not allowed to authenticate a card certificate");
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

    checkDates();

    /* Check AID consistency */
    if (!CertificateUtils::isAidValidForIssuer(
            mCardAid, issuerCertificateContent)) {
        throw CertificateValidationException(
            "Certificate AID mismatch parent certificate AID");
    }

    return std::make_shared<CardPublicKeyAdapter>(mEccPublicKey);
}

void
CalypsoCardCertificateV1Adapter::parseContent(
    const std::vector<std::uint8_t>& recoveredData)
{
    const size_t expectedSize
        = 2 * Constants::VALIDITY_DATE_SIZE + Constants::RIGHTS_SIZE
          + Constants::CARD_INFO_SIZE + Constants::RFU_SIZE
          + Constants::ECC_PUBLIC_KEY_SIZE;
    if (recoveredData.size() < expectedSize) {
        throw CertificateValidationException(
            "Invalid card certificate recovered data size: "
            + std::to_string(recoveredData.size()));
    }

    size_t position = 0;

    /* Start date */
    mStartDate = readUInt32(recoveredData, position);
    position += Constants::VALIDITY_DATE_SIZE;

    /* End date */
    mEndDate = readUInt32(recoveredData, position);
    position += Constants::VALIDITY_DATE_SIZE;

    /* Skip card rights + card info + card RFU */
    position += Constants::RIGHTS_SIZE + Constants::CARD_INFO_SIZE
                + Constants::RFU_SIZE;

    /* Card ECC public key */
    mEccPublicKey.assign(
        recoveredData.begin() + position,
        recoveredData.begin() + position + Constants::ECC_PUBLIC_KEY_SIZE);
}

void
CalypsoCardCertificateV1Adapter::checkDates() const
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

std::ostream&
operator<<(std::ostream& os, const CalypsoCardCertificateV1Adapter& cc)
{
    os << "CalypsoCardCertificateV1Adapter {"
       << "issuerKeyReference = " << HexUtil::toHex(cc.mIssuerKeyReference)
       << ", "
       << "cardAid = " << HexUtil::toHex(cc.mCardAid) << ", "
       << "cardSerialNumber = " << HexUtil::toHex(cc.mCardSerialNumber) << ", "
       << "startDate = " << HexUtil::toHex(cc.mStartDate) << ", "
       << "endDate = " << HexUtil::toHex(cc.mEndDate) << "}";

    return os;
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
