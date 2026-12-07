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

#include "keyple/card/calypso/crypto/pki/CalypsoCardCertificateParserAdapter.hpp"

#include <memory>
#include <string>
#include <vector>

#include "keyple/card/calypso/crypto/pki/CalypsoCardCertificateV1Adapter.hpp"
#include "keyple/card/calypso/crypto/pki/CalypsoCardCertificateV1Constants.hpp"
#include "keyple/core/util/HexUtil.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/CertificateValidationException.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::core::util::HexUtil;
using keypop::calypso::crypto::asymmetric::certificate::
    CertificateValidationException;

using Constants = CalypsoCardCertificateV1Constants;

std::uint8_t
CalypsoCardCertificateParserAdapter::getCertificateType() const
{
    return Constants::TYPE;
}

std::shared_ptr<CardCertificateSpi>
CalypsoCardCertificateParserAdapter::parseCertificate(
    const std::vector<std::uint8_t>& cardOutputData) const
{
    if (cardOutputData.size()
        != static_cast<size_t>(Constants::RAW_DATA_SIZE)) {
        throw CertificateValidationException(
            "Invalid card certificate size. Expected "
            + std::to_string(Constants::RAW_DATA_SIZE) + ", but got "
            + std::to_string(cardOutputData.size()));
    }

    if (cardOutputData[0] != Constants::TYPE) {
        throw CertificateValidationException(
            "Invalid card certificate type. Expected "
            + HexUtil::toHex(Constants::TYPE) + ", but got "
            + HexUtil::toHex(cardOutputData[0]));
    }

    if (cardOutputData[1] != Constants::VERSION) {
        throw CertificateValidationException(
            "Invalid card certificate version. Expected "
            + HexUtil::toHex(Constants::VERSION) + ", but got "
            + HexUtil::toHex(cardOutputData[1]));
    }

    return std::make_shared<CalypsoCardCertificateV1Adapter>(cardOutputData);
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
