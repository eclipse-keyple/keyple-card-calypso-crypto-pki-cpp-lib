/******************************************************************************
 * Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
 *                                                                            *
 * This program and the accompanying materials are made available under the   *
 * terms of the MIT License which is available at                             *
 * https://opensource.org/licenses/MIT.                                       *
 *                                                                            *
 * SPDX-License-Identifier: MIT                                               *
 ******************************************************************************/

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"

#include "keyple/card/calypso/crypto/pki/CertificateUtils.hpp"
#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"
#include "keyple/core/util/HexUtil.hpp"
#include "keyple/core/util/cpp/exception/IllegalArgumentException.hpp"
#include "keypop/calypso/crypto/asymmetric/AsymmetricCryptoException.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/CertificateValidationException.hpp"
#include "mock/CaCertificateContentSpiMock.hpp"
#include "vector/TestVectors.hpp"

using keyple::card::calypso::crypto::pki::CertificateUtils;
using keyple::card::calypso::crypto::pki::cpp::RsaPublicKey;
using keyple::core::util::HexUtil;
using keyple::core::util::cpp::exception::IllegalArgumentException;
using keypop::calypso::crypto::asymmetric::AsymmetricCryptoException;
using keypop::calypso::crypto::asymmetric::certificate::
    CertificateValidationException;

using testing::Return;
using testing::ReturnRef;

namespace {

const std::vector<uint8_t> EXPONENT_65537 = {0x01, 0x00, 0x01};

std::vector<uint8_t>
pcaModulus()
{
    return HexUtil::toByteArray(test_vectors::PCA_MODULUS);
}

} /* namespace */

TEST(CertificateUtilsTest, convertDateToBcdLong_shouldReturnBcdValue)
{
    ASSERT_EQ(
        CertificateUtils::convertDateToBcdLong(2024, 3, 7), 0x20240307ULL);
    ASSERT_EQ(
        CertificateUtils::convertDateToBcdLong(1999, 12, 31), 0x19991231ULL);
    ASSERT_EQ(CertificateUtils::convertDateToBcdLong(0, 1, 1), 0x00000101ULL);
}

TEST(CertificateUtilsTest, getCurrentDateAsBcdLong_shouldReturnPlausibleDate)
{
    const uint64_t date = CertificateUtils::getCurrentDateAsBcdLong();

    ASSERT_GE(date, 0x20240101ULL);
    ASSERT_LT(date, 0x99991231ULL);
    /* Each nibble is a decimal digit */
    for (int i = 0; i < 8; i++) {
        ASSERT_LE((date >> (4 * i)) & 0xF, 9ULL);
    }
}

TEST(CertificateUtilsTest, checkRSA2048PublicKey_whenKeyIsValid_shouldNotThrow)
{
    ASSERT_NO_THROW(
        CertificateUtils::checkRSA2048PublicKey(
            RsaPublicKey(pcaModulus(), EXPONENT_65537)));
}

TEST(CertificateUtilsTest, checkRSA2048PublicKey_whenKeyIsTooShort_shouldIAE)
{
    std::vector<uint8_t> modulus = pcaModulus();
    modulus[0] = 0x7F; /* 2047 bits */

    EXPECT_THROW(
        CertificateUtils::checkRSA2048PublicKey(
            RsaPublicKey(modulus, EXPONENT_65537)),
        IllegalArgumentException);
}

TEST(CertificateUtilsTest, checkRSA2048PublicKey_whenBadExponent_shouldIAE)
{
    EXPECT_THROW(
        CertificateUtils::checkRSA2048PublicKey(
            RsaPublicKey(pcaModulus(), {0x03})),
        IllegalArgumentException);
}

TEST(
    CertificateUtilsTest,
    generateRSAPublicKeyFromModulus_shouldCreateKeyWithExponent65537)
{
    const auto key
        = CertificateUtils::generateRSAPublicKeyFromModulus(pcaModulus());

    ASSERT_EQ(key->getModulus(), pcaModulus());
    ASSERT_EQ(key->getPublicExponent(), EXPONENT_65537);
}

TEST(
    CertificateUtilsTest,
    generateRSAPublicKeyFromModulus_whenModulusIsZero_shouldThrowACE)
{
    EXPECT_THROW(
        CertificateUtils::generateRSAPublicKeyFromModulus(
            std::vector<uint8_t>(256, 0)),
        AsymmetricCryptoException);
}

TEST(
    CertificateUtilsTest,
    checkCertificateSignatureAndRecoverData_whenValid_shouldRecoverData)
{
    const std::vector<uint8_t> recoveredData
        = CertificateUtils::checkCertificateSignatureAndRecoverData(
            HexUtil::toByteArray(test_vectors::CA_CERT),
            RsaPublicKey(pcaModulus(), EXPONENT_65537));

    /* The recovered data of a CA certificate is the end of the CA modulus */
    const std::vector<uint8_t> caModulus
        = HexUtil::toByteArray(test_vectors::CA_MODULUS);
    ASSERT_EQ(
        recoveredData,
        std::vector<uint8_t>(caModulus.begin() + 34, caModulus.end()));
}

TEST(
    CertificateUtilsTest,
    checkCertificateSignatureAndRecoverData_whenClearDataAltered_shouldThrowCVE)
{
    std::vector<uint8_t> certificate
        = HexUtil::toByteArray(test_vectors::CA_CERT);
    certificate[100] ^= 0x01;

    EXPECT_THROW(
        CertificateUtils::checkCertificateSignatureAndRecoverData(
            certificate, RsaPublicKey(pcaModulus(), EXPONENT_65537)),
        CertificateValidationException);
}

TEST(
    CertificateUtilsTest,
    checkCertificateSignatureAndRecoverData_whenSignatureAltered_shouldThrow)
{
    std::vector<uint8_t> certificate
        = HexUtil::toByteArray(test_vectors::CA_CERT);
    certificate[200] ^= 0x01;

    /* Depending on the alteration, either the structure of the signature is
     * invalid (ACE) or its verification fails (CVE) */
    bool isThrown = false;
    try {
        CertificateUtils::checkCertificateSignatureAndRecoverData(
            certificate, RsaPublicKey(pcaModulus(), EXPONENT_65537));
    } catch (const AsymmetricCryptoException&) {
        isThrown = true;
    } catch (const CertificateValidationException&) {
        isThrown = true;
    }
    ASSERT_TRUE(isThrown);
}

TEST(
    CertificateUtilsTest,
    checkCertificateSignatureAndRecoverData_whenWrongKey_shouldThrowACE)
{
    EXPECT_THROW(
        CertificateUtils::checkCertificateSignatureAndRecoverData(
            HexUtil::toByteArray(test_vectors::CA_CERT),
            RsaPublicKey(
                HexUtil::toByteArray(test_vectors::CA_MODULUS),
                EXPONENT_65537)),
        AsymmetricCryptoException);
}

TEST(
    CertificateUtilsTest,
    checkCertificateSignatureAndRecoverData_whenTooShort_shouldThrowACE)
{
    EXPECT_THROW(
        CertificateUtils::checkCertificateSignatureAndRecoverData(
            std::vector<uint8_t>(100, 0),
            RsaPublicKey(pcaModulus(), EXPONENT_65537)),
        AsymmetricCryptoException);
}

TEST(
    CertificateUtilsTest,
    checkCertificateSignatureAndRecoverData_whenSigOutOfRange_shouldThrowACE)
{
    std::vector<uint8_t> certificate
        = HexUtil::toByteArray(test_vectors::CA_CERT);
    std::fill(certificate.end() - 256, certificate.end(), 0xFF);

    EXPECT_THROW(
        CertificateUtils::checkCertificateSignatureAndRecoverData(
            certificate, RsaPublicKey(pcaModulus(), EXPONENT_65537)),
        AsymmetricCryptoException);
}

TEST(
    CertificateUtilsTest,
    checkCertificateSignatureAndRecoverData_whenSignatureIsZero_shouldThrowACE)
{
    std::vector<uint8_t> certificate
        = HexUtil::toByteArray(test_vectors::CA_CERT);
    std::fill(certificate.end() - 256, certificate.end(), 0x00);

    EXPECT_THROW(
        CertificateUtils::checkCertificateSignatureAndRecoverData(
            certificate, RsaPublicKey(pcaModulus(), EXPONENT_65537)),
        AsymmetricCryptoException);
}

TEST(CertificateUtilsTest, isAidValidForIssuer_whenNoAidCheck_shouldReturnTrue)
{
    auto issuer = std::make_shared<CaCertificateContentSpiMock>();
    EXPECT_CALL(*issuer, isAidCheckRequested()).WillRepeatedly(Return(false));

    ASSERT_TRUE(CertificateUtils::isAidValidForIssuer({1, 2, 3, 4, 5}, issuer));
}

TEST(CertificateUtilsTest, isAidValidForIssuer_whenSameAid_shouldReturnTrue)
{
    const std::vector<uint8_t> aid = {1, 2, 3, 4, 5};
    auto issuer = std::make_shared<CaCertificateContentSpiMock>();
    EXPECT_CALL(*issuer, isAidCheckRequested()).WillRepeatedly(Return(true));
    EXPECT_CALL(*issuer, isAidTruncated()).WillRepeatedly(Return(false));
    EXPECT_CALL(*issuer, getAid()).WillRepeatedly(ReturnRef(aid));

    ASSERT_TRUE(CertificateUtils::isAidValidForIssuer({1, 2, 3, 4, 5}, issuer));
    ASSERT_FALSE(
        CertificateUtils::isAidValidForIssuer({1, 2, 3, 4, 5, 6}, issuer));
    ASSERT_FALSE(
        CertificateUtils::isAidValidForIssuer({1, 2, 3, 4, 6}, issuer));
}

TEST(
    CertificateUtilsTest,
    isAidValidForIssuer_whenTruncatedAid_shouldCheckPrefix)
{
    const std::vector<uint8_t> aid = {1, 2, 3, 4, 5};
    auto issuer = std::make_shared<CaCertificateContentSpiMock>();
    EXPECT_CALL(*issuer, isAidCheckRequested()).WillRepeatedly(Return(true));
    EXPECT_CALL(*issuer, isAidTruncated()).WillRepeatedly(Return(true));
    EXPECT_CALL(*issuer, getAid()).WillRepeatedly(ReturnRef(aid));

    ASSERT_TRUE(
        CertificateUtils::isAidValidForIssuer({1, 2, 3, 4, 5, 6, 7}, issuer));
    ASSERT_TRUE(CertificateUtils::isAidValidForIssuer({1, 2, 3, 4, 5}, issuer));
    ASSERT_FALSE(CertificateUtils::isAidValidForIssuer({1, 2, 3, 4}, issuer));
    ASSERT_FALSE(
        CertificateUtils::isAidValidForIssuer({1, 2, 3, 9, 5, 6}, issuer));
}
