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

#include "keyple/card/calypso/crypto/pki/AsymmetricCryptoCardTransactionManagerAdapter.hpp"

#include <algorithm>
#include <exception>
#include <memory>
#include <vector>

#include "botan/ec_group.h"
#include "botan/ecdsa.h"
#include "botan/pubkey.h"
#include "compat/BotanCompat.hpp"
#if BOTAN_VERSION_MAJOR >= 3
#include <optional>

#include "botan/ec_apoint.h"
#endif
#include "keyple/core/util/HexUtil.hpp"
#include "keyple/core/util/cpp/Arrays.hpp"
#include "keypop/calypso/crypto/asymmetric/AsymmetricCryptoException.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keyple::core::util::HexUtil;
using keyple::core::util::cpp::Arrays;
using keypop::calypso::crypto::asymmetric::AsymmetricCryptoException;

/**
 * Botan specification of the card session signature scheme
 * (SHA256withECDSA).
 */
#if BOTAN_VERSION_MAJOR >= 3
const char* const AsymmetricCryptoCardTransactionManagerAdapter
    ::CARD_SESSION_SIGNATURE_SCHEME = "SHA-256";
#else
const char* const AsymmetricCryptoCardTransactionManagerAdapter
    ::CARD_SESSION_SIGNATURE_SCHEME = "EMSA1(SHA-256)";
#endif

/**
 * Name of the elliptic curve domain parameters.
 */
const char* const AsymmetricCryptoCardTransactionManagerAdapter
    ::EC_DOMAIN_PARAMETERS_NAME = "secp256r1";

/**
 * Size of a coordinate of a point of the curve / of a signature component.
 */
const std::size_t AsymmetricCryptoCardTransactionManagerAdapter
    ::EC_FIELD_SIZE = 32;

/**
 * Prefix of an uncompressed point encoding (SEC 1).
 */
const std::uint8_t AsymmetricCryptoCardTransactionManagerAdapter
    ::EC_UNCOMPRESSED_POINT_PREFIX = 0x04;

/**
 * First byte to be hashed for the card session signature (see requirement
 * R203).
 */
const std::uint8_t AsymmetricCryptoCardTransactionManagerAdapter
    ::PKI_SESSION_HASH_PREFIX = 0x10;

/**
 * Returns true if the provided big-endian integer is zero.
 */
bool
isZero(const std::vector<std::uint8_t>& value)
{
    return std::all_of(
        value.begin(), value.end(), [](const std::uint8_t b) { return b == 0; });
}

/* PRIVATE IMPLEMENTATION ------------------------------------------------- */

class AsymmetricCryptoCardTransactionManagerAdapter::Impl final {
public:
    Impl()
#if BOTAN_VERSION_MAJOR >= 3
    : mEcGroup(Botan::EC_Group::from_name(EC_DOMAIN_PARAMETERS_NAME))
#else
    : mEcGroup(EC_DOMAIN_PARAMETERS_NAME)
#endif
    {
    }

    void
    init(const std::vector<std::uint8_t>& cardPublicKeyRawValue)
    {
        /* Uncompressed point: 0x04 || X || Y */
        std::vector<std::uint8_t> encodedPoint;
        encodedPoint.reserve(1 + 2 * EC_FIELD_SIZE);
        encodedPoint.push_back(EC_UNCOMPRESSED_POINT_PREFIX);
        const std::vector<std::uint8_t> x
            = Arrays::copyOfRange(cardPublicKeyRawValue, 0, EC_FIELD_SIZE);
        const std::vector<std::uint8_t> y = Arrays::copyOfRange(
            cardPublicKeyRawValue, EC_FIELD_SIZE, 2 * EC_FIELD_SIZE);
        encodedPoint.insert(encodedPoint.end(), x.begin(), x.end());
        encodedPoint.insert(encodedPoint.end(), y.begin(), y.end());

#if BOTAN_VERSION_MAJOR >= 3
        const std::optional<Botan::EC_AffinePoint> point
            = Botan::EC_AffinePoint::deserialize(mEcGroup, encodedPoint);
        if (!point.has_value()) {
            throw AsymmetricCryptoException(
                "Invalid card public key: not a point of the curve");
        }
        mPublicKey.reset(new Botan::ECDSA_PublicKey(mEcGroup, point.value()));
        mVerifier.reset(new Botan::PK_Verifier(
            *mPublicKey,
            CARD_SESSION_SIGNATURE_SCHEME,
            Botan::Signature_Format::Standard));
#else
        /* OS2ECP throws if the point is not on the curve */
        const Botan::PointGFp point
            = mEcGroup.OS2ECP(encodedPoint.data(), encodedPoint.size());
        mPublicKey.reset(new Botan::ECDSA_PublicKey(mEcGroup, point));
        mVerifier.reset(new Botan::PK_Verifier(
            *mPublicKey, CARD_SESSION_SIGNATURE_SCHEME, Botan::IEEE_1363));
#endif
    }

    void
    update(const std::uint8_t data)
    {
        checkInitialized();
        mVerifier->update(data);
    }

    void
    update(const std::vector<std::uint8_t>& data)
    {
        checkInitialized();
        mVerifier->update(data.data(), data.size());
    }

    bool
    verify(const std::vector<std::uint8_t>& signature)
    {
        checkInitialized();
        return mVerifier->check_signature(signature.data(), signature.size());
    }

private:
    void
    checkInitialized() const
    {
        if (mVerifier == nullptr) {
            throw AsymmetricCryptoException("PKI session not initialized");
        }
    }

    const Botan::EC_Group mEcGroup;
    std::unique_ptr<Botan::ECDSA_PublicKey> mPublicKey;
    std::unique_ptr<Botan::PK_Verifier> mVerifier;
};

/* ADAPTER ---------------------------------------------------------------- */

AsymmetricCryptoCardTransactionManagerAdapter::
    AsymmetricCryptoCardTransactionManagerAdapter()
: mImpl(new Impl())
, mIsRequest(true)
{
}

/*
 * Destructor can only be defined in impl file as Impl type is not fully defined
 * in the header.
 */
AsymmetricCryptoCardTransactionManagerAdapter::
    ~AsymmetricCryptoCardTransactionManagerAdapter() = default;

void
AsymmetricCryptoCardTransactionManagerAdapter::initTerminalPkiSession(
    const std::shared_ptr<CardPublicKeySpi> cardPublicKey)
{
    if (cardPublicKey == nullptr) {
        throw AsymmetricCryptoException("Card public key is null");
    }

    mLogger->trace(
        "Initializing terminal PKI session [cardPublicKey=%]\n",
        HexUtil::toHex(cardPublicKey->getRawValue()));

    try {
        mImpl->init(cardPublicKey->getRawValue());
        mImpl->update(PKI_SESSION_HASH_PREFIX); /* see requirement R203 */

    } catch (const AsymmetricCryptoException&) {
        throw;
    } catch (const std::exception& e) {
        throw AsymmetricCryptoException(
            e.what(), std::make_shared<std::exception>(e));
    }

    mLogger->trace("Terminal PKI session initialized\n");
}

void
AsymmetricCryptoCardTransactionManagerAdapter::updateTerminalPkiSession(
    const std::vector<std::uint8_t>& cardApdu)
{
    try {
        std::vector<std::uint8_t> dataToHash;
        if (mIsRequest) {
            if (cardApdu.size() < 5) {
                throw AsymmetricCryptoException("Invalid card request length");
            }
            if (static_cast<size_t>(cardApdu[4]) + 6 == cardApdu.size()) {
                /* case 4 command, we ignore Le */
                dataToHash.assign(cardApdu.begin(), cardApdu.end() - 1);
            } else {
                dataToHash = cardApdu;
            }
        } else {
            dataToHash = cardApdu;
        }

        mLogger->trace("Updating hash [data=%]\n", HexUtil::toHex(dataToHash));

        mImpl->update(static_cast<std::uint8_t>(dataToHash.size()));
        mImpl->update(dataToHash);
        mIsRequest = !mIsRequest;

        mLogger->trace("Hash updated\n");

    } catch (const AsymmetricCryptoException&) {
        throw;
    } catch (const std::exception& e) {
        throw AsymmetricCryptoException(
            e.what(), std::make_shared<std::exception>(e));
    }
}

bool
AsymmetricCryptoCardTransactionManagerAdapter::isCardPkiSessionValid(
    const std::vector<std::uint8_t>& cardSessionSignature)
{
    try {
        /* Signature components r and s: first 32 bytes and next 32 bytes */
        const std::vector<std::uint8_t> r
            = Arrays::copyOfRange(cardSessionSignature, 0, EC_FIELD_SIZE);
        const std::vector<std::uint8_t> s = Arrays::copyOfRange(
            cardSessionSignature, EC_FIELD_SIZE, 2 * EC_FIELD_SIZE);

        /* Ensure that r and s are not zero to prevent invalid signatures */
        if (isZero(r) || isZero(s)) {
            throw AsymmetricCryptoException(
                "Invalid ECDSA signature. 'r' or 's' is zero, rejecting "
                "signature");
        }

        /* Botan's standard signature format is r || s (IEEE 1363) */
        std::vector<std::uint8_t> signature(r);
        signature.insert(signature.end(), s.begin(), s.end());

        return mImpl->verify(signature);

    } catch (const AsymmetricCryptoException&) {
        throw;
    } catch (const std::exception& e) {
        throw AsymmetricCryptoException(
            e.what(), std::make_shared<std::exception>(e));
    }
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
