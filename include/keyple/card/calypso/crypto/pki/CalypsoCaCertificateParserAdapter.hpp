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
#include "keypop/calypso/card/transaction/spi/CaCertificateParser.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateParserSpi.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateSpi.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keypop::calypso::card::transaction::spi::CaCertificateParser;
using keypop::calypso::crypto::asymmetric::certificate::spi::
    CaCertificateParserSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::CaCertificateSpi;

/**
 * Adapter for CaCertificateParser dedicated to the parsing of Calypso
 * version 1 compliant CA certificates.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API CalypsoCaCertificateParserAdapter final
: public CaCertificateParser,
  public CaCertificateParserSpi {
public:
    /**
     * Constructor.
     *
     * @since 0.1.0
     */
    CalypsoCaCertificateParserAdapter() = default;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    std::uint8_t getCertificateType() const override;

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    std::shared_ptr<CaCertificateSpi>
    parseCertificate(const std::vector<std::uint8_t>& cardOutputData) const
      override;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
