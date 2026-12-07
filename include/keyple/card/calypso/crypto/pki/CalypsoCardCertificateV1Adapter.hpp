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
#include <ostream>
#include <typeinfo>
#include <vector>

#include "keyple/card/calypso/crypto/pki/KeypleCardCalypsoCryptoPkiExport.hpp"
#include "keyple/core/util/cpp/Logger.hpp"
#include "keyple/core/util/cpp/LoggerFactory.hpp"
#include "keypop/calypso/card/transaction/spi/CardCertificate.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateContentSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CardCertificateSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CardPublicKeySpi.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::core::util::cpp::Logger;
using keyple::core::util::cpp::LoggerFactory;
using keypop::calypso::card::transaction::spi::CardCertificate;
using keypop::calypso::crypto::asymmetric::certificate::spi::
    CaCertificateContentSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::CardCertificateSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::CardPublicKeySpi;

/**
 * Adapter of CardCertificate for Calypso V1-compliant card certificates.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API CalypsoCardCertificateV1Adapter final
: public CardCertificate,
  public CardCertificateSpi {
public:
    /**
     * Creates a new instance from the data returned by the card.
     *
     * @param cardOutputData The raw data obtained from the card.
     * @throw IllegalArgumentException If the card AID size is invalid.
     * @since 0.1.0
     */
    explicit CalypsoCardCertificateV1Adapter(
        const std::vector<std::uint8_t>& cardOutputData);

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    const std::vector<std::uint8_t>& getIssuerPublicKeyReference() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    const std::vector<std::uint8_t>& getCardAid() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    const std::vector<std::uint8_t>& getCardSerialNumber() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    const std::shared_ptr<CardPublicKeySpi> checkCertificateAndGetPublicKey(
        const std::shared_ptr<CaCertificateContentSpi> issuerCertificateContent)
        override;

    /**
     *
     */
    friend KEYPLECARDCALYPSOCRYPTOPKI_API std::ostream&
    operator<<(std::ostream& os, const CalypsoCardCertificateV1Adapter& cc);

private:
    void parseContent(const std::vector<std::uint8_t>& recoveredData);
    void checkDates() const;

    const std::unique_ptr<Logger> mLogger
        = LoggerFactory::getLogger(typeid(CalypsoCardCertificateV1Adapter));

    const std::vector<std::uint8_t> mCertificateRawData;
    std::vector<std::uint8_t> mIssuerKeyReference;
    std::vector<std::uint8_t> mCardAid;
    std::vector<std::uint8_t> mCardSerialNumber;
    uint64_t mStartDate;
    uint64_t mEndDate;
    std::vector<std::uint8_t> mEccPublicKey;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
