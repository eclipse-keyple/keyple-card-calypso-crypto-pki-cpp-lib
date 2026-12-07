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
#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"
#include "keyple/core/util/cpp/Logger.hpp"
#include "keyple/core/util/cpp/LoggerFactory.hpp"
#include "keypop/calypso/card/transaction/spi/CaCertificate.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateContentSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateSpi.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::card::calypso::crypto::pki::cpp::RsaPublicKey;
using keyple::core::util::cpp::Logger;
using keyple::core::util::cpp::LoggerFactory;
using keypop::calypso::card::transaction::spi::CaCertificate;
using keypop::calypso::crypto::asymmetric::certificate::spi::
    CaCertificateContentSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::CaCertificateSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::cpp::PublicKey;

/**
 * Adapter of CaCertificate for Calypso V1-compliant CA certificates.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API CalypsoCaCertificateV1Adapter final
: public CaCertificate,
  public CaCertificateSpi,
  public CaCertificateContentSpi,
  public std::enable_shared_from_this<CalypsoCaCertificateV1Adapter> {
public:
    /**
     * Constructor
     *
     * @param cardOutputData The card output data containing the certificate
     * as a 384-byte byte array.
     * @since 0.1.0
     */
    explicit CalypsoCaCertificateV1Adapter(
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
    std::shared_ptr<CaCertificateContentSpi> checkCertificateAndGetContent(
        std::shared_ptr<CaCertificateContentSpi> issuerCertificateContent)
        override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    const std::shared_ptr<PublicKey> getPublicKey() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    const std::vector<std::uint8_t>& getPublicKeyReference() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    std::uint64_t getStartDate() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    std::uint64_t getEndDate() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    bool isAidCheckRequested() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    bool isAidTruncated() const override;

    /**
     * {@inheritDoc}
     *
     * <p>C++ specific: returns an empty array when no AID is defined.
     *
     * @since 0.1.0
     */
    const std::vector<std::uint8_t>& getAid() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    bool isCaCertificatesAuthenticationAllowed() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    bool isCardCertificatesAuthenticationAllowed() const override;

    /**
     *
     */
    friend KEYPLECARDCALYPSOCRYPTOPKI_API std::ostream&
    operator<<(std::ostream& os, const CalypsoCaCertificateV1Adapter& ca);

private:
    void parseContent(const std::vector<std::uint8_t>& recoveredData);
    void checkCaScope() const;
    void checkDates() const;

    const std::unique_ptr<Logger> mLogger
        = LoggerFactory::getLogger(typeid(CalypsoCaCertificateV1Adapter));

    const std::vector<std::uint8_t> mCertificateRawData;
    std::vector<std::uint8_t> mIssuerKeyReference;
    std::vector<std::uint8_t> mCaTargetKeyReference;
    uint64_t mStartDate;
    std::uint8_t mCaScope;
    uint64_t mEndDate;
    std::vector<std::uint8_t> mAid;
    bool mIsAidCheckRequested;
    bool mIsAidTruncated;
    bool mIsCardCertificatesAuthenticationAllowed;
    bool mIsCaCertificatesAuthenticationAllowed;
    std::shared_ptr<RsaPublicKey> mCaPublicKey;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
