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

#include "keyple/card/calypso/crypto/pki/KeypleCardCalypsoCryptoPkiExport.hpp"
#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"
#include "keypop/calypso/card/transaction/spi/PcaCertificate.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateContentSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/PcaCertificateSpi.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::card::calypso::crypto::pki::cpp::RsaPublicKey;
using keypop::calypso::card::transaction::spi::PcaCertificate;
using keypop::calypso::crypto::asymmetric::certificate::spi::
    CaCertificateContentSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::PcaCertificateSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::cpp::PublicKey;

/**
 * Adapter of PcaCertificate.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API PcaCertificateAdapter final
: public PcaCertificate,
  public PcaCertificateSpi,
  public CaCertificateContentSpi,
  public std::enable_shared_from_this<PcaCertificateAdapter> {
public:
    /**
     * Creates an instance from a public key and its reference.
     *
     * @param publicKeyReference The public key reference.
     * @param publicKey The public key.
     * @since 0.1.0
     */
    PcaCertificateAdapter(
        const std::vector<std::uint8_t>& publicKeyReference,
        const std::shared_ptr<RsaPublicKey> publicKey);

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    const std::shared_ptr<CaCertificateContentSpi>
    checkCertificateAndGetContent() const override;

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
     * <p>No start date is defined for a PCA certificate.
     *
     * @since 0.1.0
     */
    uint64_t getStartDate() const override;

    /**
     * {@inheritDoc}
     *
     * <p>No end date is defined for a PCA certificate.
     *
     * @since 0.1.0
     */
    uint64_t getEndDate() const override;

    /**
     * {@inheritDoc}
     *
     * <p>No AID is defined for a PCA certificate.
     *
     * @since 0.1.0
     */
    bool isAidCheckRequested() const override;

    /**
     * {@inheritDoc}
     *
     * <p>No AID is defined for a PCA certificate.
     *
     * @since 0.1.0
     */
    bool isAidTruncated() const override;

    /**
     * {@inheritDoc}
     *
     * <p>No AID is defined for a PCA certificate (empty array).
     *
     * @since 0.1.0
     */
    const std::vector<std::uint8_t>& getAid() const override;

    /**
     * {@inheritDoc}
     *
     * <p>A PCA certificate is allowed to authenticate CA certificates.
     *
     * @since 0.1.0
     */
    bool isCaCertificatesAuthenticationAllowed() const override;

    /**
     * {@inheritDoc}
     *
     * <p>A PCA certificate is allowed to authenticate card certificates.
     *
     * @since 0.1.0
     */
    bool isCardCertificatesAuthenticationAllowed() const override;

private:
    const std::vector<std::uint8_t> mPublicKeyReference;
    const std::shared_ptr<RsaPublicKey> mPublicKey;
    const std::vector<std::uint8_t> mAid;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
