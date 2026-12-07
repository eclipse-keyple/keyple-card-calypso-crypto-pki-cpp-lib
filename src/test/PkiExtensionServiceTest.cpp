/******************************************************************************
 * Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
 *                                                                            *
 * This program and the accompanying materials are made available under the   *
 * terms of the MIT License which is available at                             *
 * https://opensource.org/licenses/MIT.                                       *
 *                                                                            *
 * SPDX-License-Identifier: MIT                                               *
 ******************************************************************************/

#include <memory>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"

#include "keyple/card/calypso/crypto/pki/PkiExtensionService.hpp"
#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"
#include "keyple/core/util/HexUtil.hpp"
#include "keyple/core/util/cpp/exception/IllegalArgumentException.hpp"
#include "keyple/core/util/cpp/exception/IllegalStateException.hpp"
#include "keypop/calypso/crypto/asymmetric/AsymmetricCryptoException.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/CertificateValidationException.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateParserSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CardCertificateParserSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CardCertificateSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/PcaCertificateSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/transaction/spi/AsymmetricCryptoCardTransactionManagerFactorySpi.hpp"
#include "util/PkiExtensionServiceTestHelper.hpp"
#include "vector/TestVectors.hpp"

using keyple::card::calypso::crypto::pki::CertificateType;
using keyple::card::calypso::crypto::pki::PkiExtensionService;
using keyple::card::calypso::crypto::pki::PkiExtensionServiceTestHelper;
using keyple::card::calypso::crypto::pki::cpp::RsaPublicKey;
using keyple::core::util::HexUtil;
using keyple::core::util::cpp::exception::IllegalArgumentException;
using keyple::core::util::cpp::exception::IllegalStateException;
using keypop::calypso::crypto::asymmetric::AsymmetricCryptoException;
using keypop::calypso::crypto::asymmetric::certificate::
    CertificateValidationException;
using keypop::calypso::crypto::asymmetric::certificate::spi::
    CaCertificateContentSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::
    CaCertificateParserSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::CaCertificateSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::
    CardCertificateParserSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::CardCertificateSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::PcaCertificateSpi;
using keypop::calypso::crypto::asymmetric::transaction::spi::
    AsymmetricCryptoCardTransactionManagerFactorySpi;

namespace {

std::vector<uint8_t>
hex(const std::string& value)
{
    return HexUtil::toByteArray(value);
}

std::shared_ptr<CaCertificateContentSpi>
pcaContent()
{
    const auto pca = PkiExtensionService::getInstance()->createPcaCertificate(
        hex(test_vectors::PCA_REF), hex(test_vectors::PCA_MODULUS));
    return std::dynamic_pointer_cast<PcaCertificateSpi>(pca)
        ->checkCertificateAndGetContent();
}

std::shared_ptr<CaCertificateSpi>
parseCa(const std::string& certificate)
{
    const auto parser
        = PkiExtensionService::getInstance()->createCaCertificateParser(
            CertificateType::CALYPSO_LEGACY);
    return std::dynamic_pointer_cast<CaCertificateParserSpi>(parser)
        ->parseCertificate(hex(certificate));
}

std::shared_ptr<CardCertificateSpi>
parseCard(const std::string& certificate)
{
    const auto parser
        = PkiExtensionService::getInstance()->createCardCertificateParser(
            CertificateType::CALYPSO_LEGACY);
    return std::dynamic_pointer_cast<CardCertificateParserSpi>(parser)
        ->parseCertificate(hex(certificate));
}

std::shared_ptr<CaCertificateContentSpi>
checkCa(const std::string& certificate)
{
    return parseCa(certificate)->checkCertificateAndGetContent(pcaContent());
}

class PkiExtensionServiceTest : public testing::Test {
protected:
    void
    SetUp() override
    {
        /* Production context by default */
        PkiExtensionServiceTestHelper::reset(false);
    }
};

} /* namespace */

TEST_F(PkiExtensionServiceTest, getInstance_shouldReturnSameInstance)
{
    ASSERT_NE(PkiExtensionService::getInstance(), nullptr);
    ASSERT_EQ(
        PkiExtensionService::getInstance(), PkiExtensionService::getInstance());
}

TEST_F(PkiExtensionServiceTest, setTestMode_whenCalledFirst_shouldSetTestMode)
{
    PkiExtensionService::getInstance()->setTestMode();

    ASSERT_TRUE(PkiExtensionService::getInstance()->isTestMode());
    /* Calling it again is allowed */
    ASSERT_NO_THROW(PkiExtensionService::getInstance()->setTestMode());
}

TEST_F(PkiExtensionServiceTest, setTestMode_whenCalledTooLate_shouldISE)
{
    PkiExtensionService::getInstance()
        ->createAsymmetricCryptoCardTransactionManagerFactory();

    EXPECT_THROW(
        PkiExtensionService::getInstance()->setTestMode(),
        IllegalStateException);
}

TEST_F(
    PkiExtensionServiceTest,
    createAsymmetricCryptoCardTransactionManagerFactory_shouldCreateManagers)
{
    const auto factory
        = PkiExtensionService::getInstance()
              ->createAsymmetricCryptoCardTransactionManagerFactory();
    const auto factorySpi = std::dynamic_pointer_cast<
        AsymmetricCryptoCardTransactionManagerFactorySpi>(factory);

    ASSERT_NE(factorySpi, nullptr);
    ASSERT_NE(factorySpi->createCardTransactionManager(), nullptr);
}

TEST_F(
    PkiExtensionServiceTest,
    createPcaCertificate_fromModulus_shouldCreateRootContent)
{
    const auto content = pcaContent();

    ASSERT_EQ(content->getPublicKeyReference(), hex(test_vectors::PCA_REF));
    ASSERT_TRUE(content->isCaCertificatesAuthenticationAllowed());
    ASSERT_TRUE(content->isCardCertificatesAuthenticationAllowed());
    ASSERT_FALSE(content->isAidCheckRequested());
    ASSERT_TRUE(content->getAid().empty());
    ASSERT_EQ(content->getStartDate(), 0U);
    ASSERT_EQ(content->getEndDate(), 0U);
    const auto key
        = std::dynamic_pointer_cast<RsaPublicKey>(content->getPublicKey());
    ASSERT_NE(key, nullptr);
    ASSERT_EQ(key->getModulus(), hex(test_vectors::PCA_MODULUS));
}

TEST_F(
    PkiExtensionServiceTest,
    createPcaCertificate_fromKey_shouldCreateRootContent)
{
    const auto key = std::make_shared<RsaPublicKey>(
        hex(test_vectors::PCA_MODULUS), std::vector<uint8_t> {1, 0, 1});
    const auto pca = PkiExtensionService::getInstance()->createPcaCertificate(
        hex(test_vectors::PCA_REF), key);
    const auto content = std::dynamic_pointer_cast<PcaCertificateSpi>(pca)
                             ->checkCertificateAndGetContent();

    ASSERT_EQ(content->getPublicKey(), key);
}

TEST_F(PkiExtensionServiceTest, createPcaCertificate_whenBadReference_shouldIAE)
{
    EXPECT_THROW(
        PkiExtensionService::getInstance()->createPcaCertificate(
            std::vector<uint8_t>(28), hex(test_vectors::PCA_MODULUS)),
        IllegalArgumentException);
}

TEST_F(PkiExtensionServiceTest, createPcaCertificate_whenBadModulus_shouldIAE)
{
    EXPECT_THROW(
        PkiExtensionService::getInstance()->createPcaCertificate(
            hex(test_vectors::PCA_REF), std::vector<uint8_t>(255, 1)),
        IllegalArgumentException);
    EXPECT_THROW(
        PkiExtensionService::getInstance()->createPcaCertificate(
            hex(test_vectors::PCA_REF), std::vector<uint8_t>(256, 0)),
        IllegalArgumentException);
}

TEST_F(PkiExtensionServiceTest, createPcaCertificate_whenNullKey_shouldIAE)
{
    EXPECT_THROW(
        PkiExtensionService::getInstance()->createPcaCertificate(
            hex(test_vectors::PCA_REF), std::shared_ptr<RsaPublicKey>(nullptr)),
        IllegalArgumentException);
}

TEST_F(PkiExtensionServiceTest, createPcaCertificate_whenBadKey_shouldIAE)
{
    const auto key = std::make_shared<RsaPublicKey>(
        hex(test_vectors::PCA_MODULUS), std::vector<uint8_t> {3});

    EXPECT_THROW(
        PkiExtensionService::getInstance()->createPcaCertificate(
            hex(test_vectors::PCA_REF), key),
        IllegalArgumentException);
}

TEST_F(PkiExtensionServiceTest, createCaCertificate_whenValid_shouldCreate)
{
    const auto ca = PkiExtensionService::getInstance()->createCaCertificate(
        hex(test_vectors::CA_CERT));
    const auto caSpi = std::dynamic_pointer_cast<CaCertificateSpi>(ca);

    ASSERT_NE(caSpi, nullptr);
    ASSERT_EQ(caSpi->getIssuerPublicKeyReference(), hex(test_vectors::PCA_REF));
}

TEST_F(PkiExtensionServiceTest, createCaCertificate_whenInvalid_shouldIAE)
{
    std::vector<uint8_t> certificate = hex(test_vectors::CA_CERT);

    EXPECT_THROW(
        PkiExtensionService::getInstance()->createCaCertificate(
            std::vector<uint8_t>(certificate.begin(), certificate.end() - 1)),
        IllegalArgumentException);
    EXPECT_THROW(
        PkiExtensionService::getInstance()->createCaCertificate({}),
        IllegalArgumentException);

    certificate[0] = 0x91;
    EXPECT_THROW(
        PkiExtensionService::getInstance()->createCaCertificate(certificate),
        IllegalArgumentException);

    certificate[0] = 0x90;
    certificate[1] = 0x02;
    EXPECT_THROW(
        PkiExtensionService::getInstance()->createCaCertificate(certificate),
        IllegalArgumentException);
}

TEST_F(PkiExtensionServiceTest, caCertificateParser_whenInvalid_shouldThrowCVE)
{
    std::vector<uint8_t> certificate = hex(test_vectors::CA_CERT);
    const auto parser = std::dynamic_pointer_cast<CaCertificateParserSpi>(
        PkiExtensionService::getInstance()->createCaCertificateParser(
            CertificateType::CALYPSO_LEGACY));

    ASSERT_EQ(parser->getCertificateType(), 0x90);
    EXPECT_THROW(
        parser->parseCertificate(
            std::vector<uint8_t>(certificate.begin(), certificate.end() - 1)),
        CertificateValidationException);
    certificate[0] = 0x91;
    EXPECT_THROW(
        parser->parseCertificate(certificate), CertificateValidationException);
    certificate[0] = 0x90;
    certificate[1] = 0x02;
    EXPECT_THROW(
        parser->parseCertificate(certificate), CertificateValidationException);
}

TEST_F(
    PkiExtensionServiceTest, cardCertificateParser_whenInvalid_shouldThrowCVE)
{
    std::vector<uint8_t> certificate = hex(test_vectors::CARD_CERT);
    const auto parser = std::dynamic_pointer_cast<CardCertificateParserSpi>(
        PkiExtensionService::getInstance()->createCardCertificateParser(
            CertificateType::CALYPSO_LEGACY));

    ASSERT_EQ(parser->getCertificateType(), 0x91);
    EXPECT_THROW(
        parser->parseCertificate(
            std::vector<uint8_t>(certificate.begin(), certificate.end() - 1)),
        CertificateValidationException);
    certificate[0] = 0x90;
    EXPECT_THROW(
        parser->parseCertificate(certificate), CertificateValidationException);
    certificate[0] = 0x91;
    certificate[1] = 0x02;
    EXPECT_THROW(
        parser->parseCertificate(certificate), CertificateValidationException);
}

TEST_F(PkiExtensionServiceTest, cardCertificateParser_whenBadAidSize_shouldIAE)
{
    std::vector<uint8_t> certificate = hex(test_vectors::CARD_CERT);
    certificate[31] = 0x04;
    const auto parser = std::dynamic_pointer_cast<CardCertificateParserSpi>(
        PkiExtensionService::getInstance()->createCardCertificateParser(
            CertificateType::CALYPSO_LEGACY));

    EXPECT_THROW(
        parser->parseCertificate(certificate), IllegalArgumentException);
}

TEST_F(PkiExtensionServiceTest, chainOfTrust_whenValid_shouldReturnCardKey)
{
    /* PCA -> CA */
    const auto caContent = checkCa(test_vectors::CA_CERT);

    ASSERT_EQ(caContent->getPublicKeyReference(), hex(test_vectors::CA_REF));
    ASSERT_EQ(caContent->getStartDate(), 0x20200101U);
    ASSERT_EQ(caContent->getEndDate(), 0x20991231U);
    ASSERT_TRUE(caContent->isAidCheckRequested());
    ASSERT_TRUE(caContent->isAidTruncated());
    ASSERT_EQ(caContent->getAid(), hex(test_vectors::AID));
    ASSERT_TRUE(caContent->isCaCertificatesAuthenticationAllowed());
    ASSERT_TRUE(caContent->isCardCertificatesAuthenticationAllowed());
    const auto caKey
        = std::dynamic_pointer_cast<RsaPublicKey>(caContent->getPublicKey());
    ASSERT_NE(caKey, nullptr);
    ASSERT_EQ(caKey->getModulus(), hex(test_vectors::CA_MODULUS));

    /* CA -> card */
    const auto card = parseCard(test_vectors::CARD_CERT);

    ASSERT_EQ(card->getIssuerPublicKeyReference(), hex(test_vectors::CA_REF));
    ASSERT_EQ(card->getCardAid(), hex(test_vectors::CARD_AID));
    ASSERT_EQ(card->getCardSerialNumber(), hex(test_vectors::CARD_SERIAL));

    const auto cardPublicKey = card->checkCertificateAndGetPublicKey(caContent);

    ASSERT_EQ(cardPublicKey->getRawValue(), hex(test_vectors::CARD_ECC_PUB));
}

TEST_F(PkiExtensionServiceTest, chainOfTrust_whenCaWithoutAid_shouldBeValid)
{
    const auto caContent = checkCa(test_vectors::CA_CERT_NO_AID);

    ASSERT_FALSE(caContent->isAidCheckRequested());
    ASSERT_TRUE(caContent->getAid().empty());

    /* Any card AID is accepted */
    const auto card = parseCard(test_vectors::CARD_CERT_OTHER_AID);
    ASSERT_NO_THROW(card->checkCertificateAndGetPublicKey(caContent));
}

TEST_F(PkiExtensionServiceTest, chainOfTrust_whenCardAidMismatch_shouldCVE)
{
    const auto caContent = checkCa(test_vectors::CA_CERT);
    const auto card = parseCard(test_vectors::CARD_CERT_OTHER_AID);

    EXPECT_THROW(
        card->checkCertificateAndGetPublicKey(caContent),
        CertificateValidationException);
}

TEST_F(PkiExtensionServiceTest, chainOfTrust_whenCardNotYetValid_shouldCVE)
{
    const auto caContent = checkCa(test_vectors::CA_CERT);
    const auto card = parseCard(test_vectors::CARD_CERT_NOT_YET_VALID);

    EXPECT_THROW(
        card->checkCertificateAndGetPublicKey(caContent),
        CertificateValidationException);
}

TEST_F(PkiExtensionServiceTest, chainOfTrust_whenCaNotYetValid_shouldCVE)
{
    EXPECT_THROW(
        checkCa(test_vectors::CA_CERT_NOT_YET_VALID),
        CertificateValidationException);
}

TEST_F(PkiExtensionServiceTest, chainOfTrust_whenCaExpired_shouldOnlyWarn)
{
    ASSERT_NO_THROW(checkCa(test_vectors::CA_CERT_EXPIRED));
}

TEST_F(PkiExtensionServiceTest, chainOfTrust_whenCaWithoutRights_shouldCVE)
{
    const auto caContent = checkCa(test_vectors::CA_CERT_NO_RIGHTS);

    ASSERT_FALSE(caContent->isCaCertificatesAuthenticationAllowed());
    ASSERT_FALSE(caContent->isCardCertificatesAuthenticationAllowed());

    const auto card = parseCard(test_vectors::CARD_CERT);
    EXPECT_THROW(
        card->checkCertificateAndGetPublicKey(caContent),
        CertificateValidationException);

    const auto ca = parseCa(test_vectors::CA_CERT);
    EXPECT_THROW(
        ca->checkCertificateAndGetContent(caContent),
        CertificateValidationException);
}

TEST_F(PkiExtensionServiceTest, chainOfTrust_whenAlteredCertificate_shouldCVE)
{
    std::vector<uint8_t> certificate = hex(test_vectors::CARD_CERT);
    certificate[50] ^= 0x01; /* serial number */
    const auto caContent = checkCa(test_vectors::CA_CERT);
    const auto parser = std::dynamic_pointer_cast<CardCertificateParserSpi>(
        PkiExtensionService::getInstance()->createCardCertificateParser(
            CertificateType::CALYPSO_LEGACY));

    EXPECT_THROW(
        parser->parseCertificate(certificate)
            ->checkCertificateAndGetPublicKey(caContent),
        CertificateValidationException);
}

TEST_F(PkiExtensionServiceTest, caScope_inProductionContext)
{
    ASSERT_NO_THROW(checkCa(test_vectors::CA_CERT_PROD));
    EXPECT_THROW(
        checkCa(test_vectors::CA_CERT_TEST), CertificateValidationException);
    EXPECT_THROW(
        checkCa(test_vectors::CA_CERT_BAD_SCOPE),
        CertificateValidationException);
}

TEST_F(PkiExtensionServiceTest, caScope_inTestContext)
{
    PkiExtensionService::getInstance()->setTestMode();

    EXPECT_THROW(
        checkCa(test_vectors::CA_CERT_PROD), CertificateValidationException);
    ASSERT_NO_THROW(checkCa(test_vectors::CA_CERT_TEST));
    ASSERT_NO_THROW(checkCa(test_vectors::CA_CERT));
    EXPECT_THROW(
        checkCa(test_vectors::CA_CERT_BAD_SCOPE),
        CertificateValidationException);
}
