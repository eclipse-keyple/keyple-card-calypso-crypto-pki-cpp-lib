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

#include "keyple/card/calypso/crypto/pki/CertificateType.hpp"
#include "keyple/card/calypso/crypto/pki/KeypleCardCalypsoCryptoPkiExport.hpp"
#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"
#include "keypop/calypso/card/transaction/spi/AsymmetricCryptoCardTransactionManagerFactory.hpp"
#include "keypop/calypso/card/transaction/spi/CaCertificate.hpp"
#include "keypop/calypso/card/transaction/spi/CaCertificateParser.hpp"
#include "keypop/calypso/card/transaction/spi/CardCertificateParser.hpp"
#include "keypop/calypso/card/transaction/spi/PcaCertificate.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::card::calypso::crypto::pki::cpp::RsaPublicKey;
using keypop::calypso::card::transaction::spi::
    AsymmetricCryptoCardTransactionManagerFactory;
using keypop::calypso::card::transaction::spi::CaCertificate;
using keypop::calypso::card::transaction::spi::CaCertificateParser;
using keypop::calypso::card::transaction::spi::CardCertificateParser;
using keypop::calypso::card::transaction::spi::PcaCertificate;

/**
 * Extension service dedicated to the management of Calypso PKI card
 * transaction and certificate creation.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API PkiExtensionService final {
public:
    /**
     * Returns the service instance.
     *
     * @return A non-null reference.
     * @since 0.1.0
     */
    static std::shared_ptr<PkiExtensionService> getInstance();

    /**
     * Sets the system in test mode.
     *
     * <p>In test mode, the system requires the use of test certificates.
     *
     * <p>Note that enabling test mode should only be done in testing and
     * development environments. It should not be used in production as it may
     * compromise system security or integrity.
     *
     * <p>The test mode can be set only just after the creation of the
     * instance, this means that as soon as one of the class's other methods is
     * called, the call to this method will generate an IllegalStateException
     * exception if the test mode has not been set yet.
     *
     * @throw IllegalStateException If the test mode is set too late.
     * @since 0.1.0
     */
    void setTestMode();

    /**
     * Creates a factory for asymmetric crypto card transaction managers.
     *
     * @return A non-null reference.
     * @since 0.1.0
     */
    std::shared_ptr<AsymmetricCryptoCardTransactionManagerFactory>
    createAsymmetricCryptoCardTransactionManagerFactory();

    /**
     * Creates a PcaCertificate from a provided 2048-bit RSA public key with a
     * public exponent equal to 65537, to be injected as root certificate of
     * the chain of trust in the security settings of a card PKI transaction.
     *
     * @param pcaPublicKeyReference The PCA public key reference (29 bytes).
     * @param pcaPublicKey The PCA public key (2048-bit RSA key with public
     * exponent equal to 65537).
     * @return A non-null reference.
     * @throw IllegalArgumentException If the public key reference or the key
     * is null or invalid.
     * @since 0.1.0
     */
    std::shared_ptr<PcaCertificate> createPcaCertificate(
        const std::vector<std::uint8_t>& pcaPublicKeyReference,
        const std::shared_ptr<RsaPublicKey> pcaPublicKey);

    /**
     * Creates a PcaCertificate from a provided 2048-bit RSA key modulus with a
     * public exponent equal to 65537, to be injected as root certificate of
     * the chain of trust in the security settings of a card PKI transaction.
     *
     * @param pcaPublicKeyReference The PCA public key reference (29 bytes).
     * @param pcaPublicKeyModulus The RSA public key modulus (256 bytes).
     * @return A non-null reference.
     * @throw IllegalArgumentException If the public key reference or the key
     * modulus is null or invalid.
     * @since 0.1.0
     */
    std::shared_ptr<PcaCertificate> createPcaCertificate(
        const std::vector<std::uint8_t>& pcaPublicKeyReference,
        const std::vector<std::uint8_t>& pcaPublicKeyModulus);

    /**
     * Creates a CaCertificate from raw data of a CA certificate provided as a
     * 384-byte byte array, to be injected as intermediate certificate of the
     * chain of trust in the security settings of a card PKI transaction.
     *
     * <p>Currently, only CA certificates conforming to Calypso format V1 are
     * supported.
     *
     * @param caCertificate The 384-byte byte array containing the CA
     * certificate data.
     * @return A non-null reference.
     * @throw IllegalArgumentException If the provided value is null or
     * invalid.
     * @since 0.1.0
     */
    std::shared_ptr<CaCertificate>
    createCaCertificate(const std::vector<std::uint8_t>& caCertificate);

    /**
     * Creates a CaCertificateParser object specifically tailored to parse
     * card CA certificates having the given CA certificate type, to be
     * injected in the security settings of a card PKI transaction.
     *
     * <p>This method selects and instantiates the appropriate
     * CaCertificateParser implementation based on the provided
     * CertificateType. This ensures that the parser is capable of handling
     * the specific format and structure of the certificate type, enabling
     * accurate parsing and data extraction.
     *
     * <p>Currently, only CA certificates conforming to Calypso format V1 are
     * supported.
     *
     * @param certificateType The type of CA certificate to be parsed,
     * indicating the expected format and structure.
     * @return A non-null reference.
     * @since 0.1.0
     */
    std::shared_ptr<CaCertificateParser>
    createCaCertificateParser(const CertificateType certificateType);

    /**
     * Creates a CardCertificateParser object specifically tailored to parse
     * card certificates having the given card certificate type, to be injected
     * in the security settings of a card PKI transaction.
     *
     * <p>This method selects and instantiates the appropriate
     * CardCertificateParser implementation based on the provided
     * CertificateType. This ensures that the parser is capable of handling
     * the specific format and structure of the certificate type, enabling
     * accurate parsing and data extraction.
     *
     * <p>Currently, only card certificates conforming to Calypso format V1 are
     * supported.
     *
     * @param certificateType The type of card certificate to be parsed,
     * indicating the expected format and structure.
     * @return A non-null reference.
     * @since 0.1.0
     */
    std::shared_ptr<CardCertificateParser>
    createCardCertificateParser(const CertificateType certificateType);

    /**
     * (package-private)<br>
     * Checks if the system is in test mode.
     *
     * @return true if the system is in test mode, false otherwise.
     * @since 0.1.0
     */
    bool isTestMode() const;

private:
    /**
     * Gives the unit tests access to the private state of the singleton (C++
     * specific: there is no way to reset the test mode configuration
     * otherwise).
     */
    friend class PkiExtensionServiceTestHelper;

    /**
     * Singleton
     */
    PkiExtensionService();

    static std::shared_ptr<PkiExtensionService> mInstance;
    bool mIsTestMode;
    bool mIsTestModeConfigurable;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
