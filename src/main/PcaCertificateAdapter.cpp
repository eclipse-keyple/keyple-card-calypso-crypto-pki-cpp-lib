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

#include "keyple/card/calypso/crypto/pki/PcaCertificateAdapter.hpp"

#include <memory>
#include <vector>

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

PcaCertificateAdapter::PcaCertificateAdapter(
    const std::vector<std::uint8_t>& publicKeyReference,
    const std::shared_ptr<RsaPublicKey> publicKey)
: mPublicKeyReference(publicKeyReference)
, mPublicKey(publicKey)
{
}

const std::shared_ptr<CaCertificateContentSpi>
PcaCertificateAdapter::checkCertificateAndGetContent() const
{
    return std::const_pointer_cast<PcaCertificateAdapter>(shared_from_this());
}

const std::shared_ptr<PublicKey>
PcaCertificateAdapter::getPublicKey() const
{
    return mPublicKey;
}

const std::vector<std::uint8_t>&
PcaCertificateAdapter::getPublicKeyReference() const
{
    return mPublicKeyReference;
}

std::uint64_t
PcaCertificateAdapter::getStartDate() const
{
    /* No start date defined for a PCA certificate */
    return 0;
}

std::uint64_t
PcaCertificateAdapter::getEndDate() const
{
    /* No end date defined for a PCA certificate */
    return 0;
}

bool
PcaCertificateAdapter::isAidCheckRequested() const
{
    /* No AID for a PCA certificate */
    return false;
}

bool
PcaCertificateAdapter::isAidTruncated() const
{
    /* No AID for a PCA certificate */
    return false;
}

const std::vector<std::uint8_t>&
PcaCertificateAdapter::getAid() const
{
    /* No AID for a PCA certificate */
    return mAid;
}

bool
PcaCertificateAdapter::isCaCertificatesAuthenticationAllowed() const
{
    /* A PCA certificate is allowed to authenticate CA certificates */
    return true;
}

bool
PcaCertificateAdapter::isCardCertificatesAuthenticationAllowed() const
{
    /* A PCA certificate is allowed to authenticate card certificates */
    return true;
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
