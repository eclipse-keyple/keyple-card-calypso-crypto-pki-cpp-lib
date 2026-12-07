/******************************************************************************
 * Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
 *                                                                            *
 * This program and the accompanying materials are made available under the   *
 * terms of the MIT License which is available at                             *
 * https://opensource.org/licenses/MIT.                                       *
 *                                                                            *
 * SPDX-License-Identifier: MIT                                               *
 ******************************************************************************/

/*
 * Conformance tests based on the reference example of the Calypso Networks
 * Association technical note #325 (PKI mode example: certificates and session
 * signature verification), see vector/Tn325Vectors.hpp.
 */

#include <memory>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"

#include "keyple/card/calypso/crypto/pki/AsymmetricCryptoCardTransactionManagerAdapter.hpp"
#include "keyple/card/calypso/crypto/pki/PkiExtensionService.hpp"
#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"
#include "keyple/core/util/HexUtil.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/CertificateValidationException.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateParserSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CardCertificateParserSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CardCertificateSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/PcaCertificateSpi.hpp"
#include "util/PkiExtensionServiceTestHelper.hpp"
#include "vector/Tn325Vectors.hpp"

using keyple::card::calypso::crypto::pki::
    AsymmetricCryptoCardTransactionManagerAdapter;
using keyple::card::calypso::crypto::pki::CertificateType;
using keyple::card::calypso::crypto::pki::PkiExtensionService;
using keyple::card::calypso::crypto::pki::PkiExtensionServiceTestHelper;
using keyple::card::calypso::crypto::pki::cpp::RsaPublicKey;
using keyple::core::util::HexUtil;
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
using keypop::calypso::crypto::asymmetric::certificate::spi::CardPublicKeySpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::PcaCertificateSpi;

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
        hex(tn325::PCA_REF), hex(tn325::PCA_MODULUS));
    return std::dynamic_pointer_cast<PcaCertificateSpi>(pca)
        ->checkCertificateAndGetContent();
}

std::shared_ptr<CaCertificateSpi>
parseCa(const std::vector<uint8_t>& certificate)
{
    const auto parser = std::dynamic_pointer_cast<CaCertificateParserSpi>(
        PkiExtensionService::getInstance()->createCaCertificateParser(
            CertificateType::CALYPSO_LEGACY));
    return parser->parseCertificate(certificate);
}

std::shared_ptr<CardCertificateSpi>
parseCard(const std::vector<uint8_t>& certificate)
{
    const auto parser = std::dynamic_pointer_cast<CardCertificateParserSpi>(
        PkiExtensionService::getInstance()->createCardCertificateParser(
            CertificateType::CALYPSO_LEGACY));
    return parser->parseCertificate(certificate);
}

std::shared_ptr<CaCertificateContentSpi>
caContent()
{
    return parseCa(hex(tn325::CA_CERT))
        ->checkCertificateAndGetContent(pcaContent());
}

std::shared_ptr<CardPublicKeySpi>
cardPublicKey()
{
    return parseCard(hex(tn325::CARD_CERT))
        ->checkCertificateAndGetPublicKey(caContent());
}

/**
 * The APDUs of the PKI session, in the exchange order.
 */
std::vector<std::vector<uint8_t>>
sessionApdus()
{
    return {
        hex(tn325::OPEN_SECURE_SESSION_CMD),
        hex(tn325::OPEN_SECURE_SESSION_RSP),
        hex(tn325::READ_RECORD_1_CMD),
        hex(tn325::READ_RECORD_1_RSP),
        hex(tn325::READ_RECORD_2_CMD),
        hex(tn325::READ_RECORD_2_RSP)};
}

/**
 * Runs the PKI session with the provided APDUs and checks the provided
 * session signature.
 */
bool
isSessionValid(
    const std::vector<std::vector<uint8_t>>& apdus,
    const std::vector<uint8_t>& signature)
{
    AsymmetricCryptoCardTransactionManagerAdapter manager;
    manager.initTerminalPkiSession(cardPublicKey());
    for (const auto& apdu : apdus) {
        manager.updateTerminalPkiSession(apdu);
    }
    return manager.isCardPkiSessionValid(signature);
}

class Tn325Test : public testing::Test {
protected:
    void
    SetUp() override
    {
        /* The TN-325 CA certificate is a test certificate (scope 01) */
        PkiExtensionServiceTestHelper::reset(true);
    }

    void
    TearDown() override
    {
        PkiExtensionServiceTestHelper::reset(false);
    }
};

} /* namespace */

/* CERTIFICATES ----------------------------------------------------------- */

TEST_F(Tn325Test, caCertificate_shouldBeParsed)
{
    const auto ca = parseCa(hex(tn325::CA_CERT));

    ASSERT_EQ(ca->getIssuerPublicKeyReference(), hex(tn325::PCA_REF));
}

TEST_F(Tn325Test, caCertificate_whenCheckedWithPca_shouldProvideCaContent)
{
    const auto content = caContent();

    const auto caPublicKey
        = std::dynamic_pointer_cast<RsaPublicKey>(content->getPublicKey());
    ASSERT_NE(caPublicKey, nullptr);
    ASSERT_EQ(caPublicKey->getModulus(), hex(tn325::CA_MODULUS));
    ASSERT_EQ(caPublicKey->getPublicExponent(), hex("010001"));
    ASSERT_EQ(content->getPublicKeyReference(), hex(tn325::CA_REF));
    ASSERT_EQ(content->getStartDate(), 0x20190331U);
    ASSERT_EQ(content->getEndDate(), 0U);
    ASSERT_TRUE(content->isAidCheckRequested());
    ASSERT_FALSE(content->isAidTruncated());
    ASSERT_EQ(content->getAid(), hex(tn325::AID));
    /* CA rights 09h */
    ASSERT_FALSE(content->isCaCertificatesAuthenticationAllowed());
    ASSERT_TRUE(content->isCardCertificatesAuthenticationAllowed());
}

TEST_F(Tn325Test, caCertificate_inProductionContext_shouldThrowCVE)
{
    PkiExtensionServiceTestHelper::reset(false);

    EXPECT_THROW(caContent(), CertificateValidationException);
}

TEST_F(Tn325Test, caCertificate_whenClearDataAltered_shouldThrowCVE)
{
    std::vector<uint8_t> certificate = hex(tn325::CA_CERT);
    certificate[100] ^= 0x01; /* CA public key header */

    EXPECT_THROW(
        parseCa(certificate)->checkCertificateAndGetContent(pcaContent()),
        CertificateValidationException);
}

TEST_F(Tn325Test, caCertificate_whenIssuerNotAllowed_shouldThrowCVE)
{
    /* The TN-325 CA (rights 09h) is not allowed to authenticate a CA
     * certificate */
    EXPECT_THROW(
        parseCa(hex(tn325::CA_CERT))
            ->checkCertificateAndGetContent(caContent()),
        CertificateValidationException);
}

TEST_F(Tn325Test, cardCertificate_shouldBeParsed)
{
    const auto card = parseCard(hex(tn325::CARD_CERT));

    ASSERT_EQ(card->getIssuerPublicKeyReference(), hex(tn325::CA_REF));
    ASSERT_EQ(card->getCardAid(), hex(tn325::AID));
    ASSERT_EQ(card->getCardSerialNumber(), hex(tn325::CARD_SERIAL_NUMBER));
}

TEST_F(Tn325Test, cardCertificate_whenCheckedWithCa_shouldProvideCardPub)
{
    ASSERT_EQ(cardPublicKey()->getRawValue(), hex(tn325::CARD_ECC_PUBLIC_KEY));
}

TEST_F(Tn325Test, cardCertificate_whenClearDataAltered_shouldThrowCVE)
{
    std::vector<uint8_t> certificate = hex(tn325::CARD_CERT);
    certificate[50] ^= 0x01; /* Card serial number */

    EXPECT_THROW(
        parseCard(certificate)->checkCertificateAndGetPublicKey(caContent()),
        CertificateValidationException);
}

/* SESSION SIGNATURE ------------------------------------------------------ */

TEST_F(Tn325Test, sessionSignature_shouldBeValid)
{
    ASSERT_TRUE(isSessionValid(sessionApdus(), hex(tn325::SESSION_SIGNATURE)));
}

TEST_F(Tn325Test, sessionSignature_whenLeAlreadyRemoved_shouldBeValid)
{
    /* Le of the case 4 Open Secure Session command is not signed */
    std::vector<std::vector<uint8_t>> apdus = sessionApdus();
    apdus[0].pop_back();

    ASSERT_TRUE(isSessionValid(apdus, hex(tn325::SESSION_SIGNATURE)));
}

TEST_F(Tn325Test, sessionSignature_whenRAltered_shouldBeInvalid)
{
    std::vector<uint8_t> signature = hex(tn325::SESSION_SIGNATURE);
    signature[0] ^= 0x01;

    ASSERT_FALSE(isSessionValid(sessionApdus(), signature));
}

TEST_F(Tn325Test, sessionSignature_whenSAltered_shouldBeInvalid)
{
    std::vector<uint8_t> signature = hex(tn325::SESSION_SIGNATURE);
    signature[63] ^= 0x01;

    ASSERT_FALSE(isSessionValid(sessionApdus(), signature));
}

TEST_F(Tn325Test, sessionSignature_whenResponseAltered_shouldBeInvalid)
{
    std::vector<std::vector<uint8_t>> apdus = sessionApdus();
    apdus[5][0] ^= 0x01; /* Contract data */

    ASSERT_FALSE(isSessionValid(apdus, hex(tn325::SESSION_SIGNATURE)));
}

TEST_F(Tn325Test, sessionSignature_whenApduPairMissing_shouldBeInvalid)
{
    std::vector<std::vector<uint8_t>> apdus = sessionApdus();
    apdus.resize(4);

    ASSERT_FALSE(isSessionValid(apdus, hex(tn325::SESSION_SIGNATURE)));
}
