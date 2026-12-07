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

#include "keyple/card/calypso/crypto/pki/PkiExtensionService.hpp"

#include <memory>
#include <vector>

#include "keyple/card/calypso/crypto/pki/AsymmetricCryptoCardTransactionManagerFactoryAdapter.hpp"
#include "keyple/card/calypso/crypto/pki/CalypsoCaCertificateParserAdapter.hpp"
#include "keyple/card/calypso/crypto/pki/CalypsoCaCertificateV1Adapter.hpp"
#include "keyple/card/calypso/crypto/pki/CalypsoCaCertificateV1Constants.hpp"
#include "keyple/card/calypso/crypto/pki/CalypsoCardCertificateParserAdapter.hpp"
#include "keyple/card/calypso/crypto/pki/CertificateUtils.hpp"
#include "keyple/card/calypso/crypto/pki/PcaCertificateAdapter.hpp"
#include "keyple/core/util/KeypleAssert.hpp"
#include "keyple/core/util/cpp/exception/IllegalArgumentException.hpp"
#include "keyple/core/util/cpp/exception/IllegalStateException.hpp"
#include "keypop/calypso/crypto/asymmetric/AsymmetricCryptoException.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::core::util::Assert;
using keyple::core::util::cpp::exception::IllegalArgumentException;
using keyple::core::util::cpp::exception::IllegalStateException;
using keypop::calypso::crypto::asymmetric::AsymmetricCryptoException;

using Constants = CalypsoCaCertificateV1Constants;

std::shared_ptr<PkiExtensionService> PkiExtensionService::mInstance = nullptr;

PkiExtensionService::PkiExtensionService()
: mIsTestMode(false)
, mIsTestModeConfigurable(true)
{
}

std::shared_ptr<PkiExtensionService>
PkiExtensionService::getInstance()
{
    if (mInstance == nullptr) {
        mInstance
            = std::shared_ptr<PkiExtensionService>(new PkiExtensionService());
    }

    return mInstance;
}

void
PkiExtensionService::setTestMode()
{
    if (!mIsTestMode && !mIsTestModeConfigurable) {
        throw IllegalStateException("Test mode must be set first");
    }

    mIsTestMode = true;
    mIsTestModeConfigurable = false;
}

std::shared_ptr<AsymmetricCryptoCardTransactionManagerFactory>
PkiExtensionService::createAsymmetricCryptoCardTransactionManagerFactory()
{
    mIsTestModeConfigurable = false; /* Force test mode to be set first */

    return std::make_shared<
        AsymmetricCryptoCardTransactionManagerFactoryAdapter>();
}

std::shared_ptr<PcaCertificate>
PkiExtensionService::createPcaCertificate(
    const std::vector<std::uint8_t>& pcaPublicKeyReference,
    const std::shared_ptr<RsaPublicKey> pcaPublicKey)
{
    Assert::getInstance()
        .isEqual(
            pcaPublicKeyReference.size(),
            Constants::KEY_REFERENCE_SIZE,
            "pcaPublicKeyReference length")
        .notNull(pcaPublicKey, "pcaPublicKey");

    CertificateUtils::checkRSA2048PublicKey(*pcaPublicKey);

    mIsTestModeConfigurable = false; /* Force test mode to be set first */

    return std::make_shared<PcaCertificateAdapter>(
        pcaPublicKeyReference, pcaPublicKey);
}

std::shared_ptr<PcaCertificate>
PkiExtensionService::createPcaCertificate(
    const std::vector<std::uint8_t>& pcaPublicKeyReference,
    const std::vector<std::uint8_t>& pcaPublicKeyModulus)
{
    Assert::getInstance()
        .isEqual(
            pcaPublicKeyReference.size(),
            Constants::KEY_REFERENCE_SIZE,
            "pcaPublicKeyReference length")
        .isEqual(
            pcaPublicKeyModulus.size(),
            Constants::RSA_KEY_SIZE,
            "pcaPublicKeyModulus length");

    std::shared_ptr<RsaPublicKey> pcaPublicKey;
    try {
        pcaPublicKey = CertificateUtils::generateRSAPublicKeyFromModulus(
            pcaPublicKeyModulus);
    } catch (const AsymmetricCryptoException& e) {
        throw IllegalArgumentException(e.what());
    }

    mIsTestModeConfigurable = false; /* Force test mode to be set first */

    return std::make_shared<PcaCertificateAdapter>(
        pcaPublicKeyReference, pcaPublicKey);
}

std::shared_ptr<CaCertificate>
PkiExtensionService::createCaCertificate(
    const std::vector<std::uint8_t>& caCertificate)
{
    /* Checks are performed sequentially: the type and the version can only be
     * read once the length has been checked */
    Assert::getInstance().isEqual(
        caCertificate.size(), Constants::RAW_DATA_SIZE, "caCertificate length");
    Assert::getInstance().isEqual(
        caCertificate[0], Constants::TYPE, "caCertificate type");
    Assert::getInstance().isEqual(
        caCertificate[1], Constants::VERSION, "caCertificate version");

    mIsTestModeConfigurable = false; /* Force test mode to be set first */

    return std::make_shared<CalypsoCaCertificateV1Adapter>(caCertificate);
}

std::shared_ptr<CaCertificateParser>
PkiExtensionService::createCaCertificateParser(
    const CertificateType certificateType)
{
    /* Only Calypso V1 (legacy) certificates are currently supported */
    (void)certificateType;

    mIsTestModeConfigurable = false; /* Force test mode to be set first */

    return std::make_shared<CalypsoCaCertificateParserAdapter>();
}

std::shared_ptr<CardCertificateParser>
PkiExtensionService::createCardCertificateParser(
    const CertificateType certificateType)
{
    /* Only Calypso V1 (legacy) certificates are currently supported */
    (void)certificateType;

    mIsTestModeConfigurable = false; /* Force test mode to be set first */

    return std::make_shared<CalypsoCardCertificateParserAdapter>();
}

bool
PkiExtensionService::isTestMode() const
{
    return mIsTestMode;
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
