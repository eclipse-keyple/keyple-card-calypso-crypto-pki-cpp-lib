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
#include <typeinfo>
#include <vector>

#include "keyple/card/calypso/crypto/pki/KeypleCardCalypsoCryptoPkiExport.hpp"
#include "keyple/core/util/cpp/Logger.hpp"
#include "keyple/core/util/cpp/LoggerFactory.hpp"
#include "keypop/calypso/card/transaction/spi/CardTransactionCryptoExtension.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CardPublicKeySpi.hpp"
#include "keypop/calypso/crypto/asymmetric/transaction/spi/AsymmetricCryptoCardTransactionManagerSpi.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::core::util::cpp::Logger;
using keyple::core::util::cpp::LoggerFactory;
using keypop::calypso::card::transaction::spi::CardTransactionCryptoExtension;
using keypop::calypso::crypto::asymmetric::certificate::spi::CardPublicKeySpi;
using keypop::calypso::crypto::asymmetric::transaction::spi::
    AsymmetricCryptoCardTransactionManagerSpi;

/**
 * Adapter of AsymmetricCryptoCardTransactionManagerSpi &
 * CardTransactionCryptoExtension.
 *
 * <p>The card session signature is verified using ECDSA on the secp256r1
 * curve with SHA-256 (SHA256withECDSA).
 *
 * <p>C++ specific: the cryptographic operations are delegated to the Botan
 * cryptographic library, which is hidden behind a private implementation.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API
    AsymmetricCryptoCardTransactionManagerAdapter final
: public AsymmetricCryptoCardTransactionManagerSpi,
  public CardTransactionCryptoExtension {
public:
    /**
     * Constructor
     *
     * <p>Initializes the necessary cryptographic components used for card
     * transaction management.
     *
     * @since 0.1.0
     */
    AsymmetricCryptoCardTransactionManagerAdapter();

    /**
     * Destructor
     */
    ~AsymmetricCryptoCardTransactionManagerAdapter();

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    void initTerminalPkiSession(
        const std::shared_ptr<CardPublicKeySpi> cardPublicKey) override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    void
    updateTerminalPkiSession(const std::vector<uint8_t>& cardApdu) override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    bool isCardPkiSessionValid(
        const std::vector<uint8_t>& cardSessionSignature) override;

private:

    /**
    * Botan specification of the card session signature scheme
    * (SHA256withECDSA).
    */
#if BOTAN_VERSION_MAJOR >= 3
    const char* const CARD_SESSION_SIGNATURE_SCHEME = "SHA-256";
#else
    static const char* const CARD_SESSION_SIGNATURE_SCHEME;
#endif

    /**
    * Name of the elliptic curve domain parameters.
    */
    static const char* const EC_DOMAIN_PARAMETERS_NAME;

    /**
    * Size of a coordinate of a point of the curve / of a signature component.
    */
    static const std::size_t EC_FIELD_SIZE;

    /**
    * Prefix of an uncompressed point encoding (SEC 1).
    */
    static const std::uint8_t EC_UNCOMPRESSED_POINT_PREFIX;

    /**
    * First byte to be hashed for the card session signature (see requirement
    * R203).
    */
    static const std::uint8_t PKI_SESSION_HASH_PREFIX;

    /**
     * Private implementation, holding the cryptographic objects.
     */
    class Impl;

    /**
     *
     */
    const std::unique_ptr<Logger> mLogger = LoggerFactory::getLogger(
        typeid(AsymmetricCryptoCardTransactionManagerAdapter));

    /**
     *
     */
    std::unique_ptr<Impl> mImpl;

    /**
     *
     */
    bool mIsRequest;

    /**
     * Delete copy constructor.
     */
    AsymmetricCryptoCardTransactionManagerAdapter(
        const AsymmetricCryptoCardTransactionManagerAdapter&) = delete;

    /**
     * Deleve assignment operator.
     */
    AsymmetricCryptoCardTransactionManagerAdapter&
    operator=(const AsymmetricCryptoCardTransactionManagerAdapter&) = delete;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
