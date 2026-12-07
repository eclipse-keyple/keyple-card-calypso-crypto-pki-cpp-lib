/******************************************************************************
 * Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
 *                                                                            *
 * This program and the accompanying materials are made available under the   *
 * terms of the MIT License which is available at                             *
 * https://opensource.org/licenses/MIT.                                       *
 *                                                                            *
 * SPDX-License-Identifier: MIT                                               *
 ******************************************************************************/

#include <memory>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"

#include "keyple/card/calypso/crypto/pki/AsymmetricCryptoCardTransactionManagerAdapter.hpp"
#include "keyple/card/calypso/crypto/pki/CardPublicKeyAdapter.hpp"
#include "keyple/core/util/HexUtil.hpp"
#include "keypop/calypso/crypto/asymmetric/AsymmetricCryptoException.hpp"
#include "vector/TestVectors.hpp"

using keyple::card::calypso::crypto::pki::
    AsymmetricCryptoCardTransactionManagerAdapter;
using keyple::card::calypso::crypto::pki::CardPublicKeyAdapter;
using keyple::core::util::HexUtil;
using keypop::calypso::crypto::asymmetric::AsymmetricCryptoException;

namespace {

const std::string ECC_KEY_VALID
    = "7D6E7314CA9B2E601FBF4CA144979B88F996D8A04D9F1E63E61CBECFBD0B0DE0"
      "ED84C5A052BFDAF1BC496762CE3ACB046C64959E1938ACA18DF97C278EFEE271";
const std::string ECC_KEY_INVALID = "FFFF";
const std::string ZERO_VALUE
    = "0000000000000000000000000000000000000000000000000000000000000000";
const std::string VALID_VALUE
    = "7D6E7314CA9B2E601FBF4CA144979B88F996D8A04D9F1E63E61CBECFBD0B0DE0";

std::shared_ptr<CardPublicKeyAdapter>
cardPublicKey(const std::string& hex)
{
    return std::make_shared<CardPublicKeyAdapter>(HexUtil::toByteArray(hex));
}

/**
 * Runs a full PKI session with the BouncyCastle generated APDUs.
 */
void
updateSessionWithTestApdus(
    AsymmetricCryptoCardTransactionManagerAdapter& adapter)
{
    const std::vector<std::string> apdus
        = {test_vectors::APDU_0,
           test_vectors::APDU_1,
           test_vectors::APDU_2,
           test_vectors::APDU_3,
           test_vectors::APDU_4,
           test_vectors::APDU_5};
    for (const auto& apdu : apdus) {
        adapter.updateTerminalPkiSession(HexUtil::toByteArray(apdu));
    }
}

} /* namespace */

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    initTerminalPkiSession_whenPublicKeyIsValid_shouldInitializeSignature)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;

    ASSERT_NO_THROW(
        adapter.initTerminalPkiSession(cardPublicKey(ECC_KEY_VALID)));
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    initTerminalPkiSession_whenPublicKeyIsInvalid_shouldThrowACE)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;

    EXPECT_THROW(
        adapter.initTerminalPkiSession(cardPublicKey(ECC_KEY_INVALID)),
        AsymmetricCryptoException);
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    initTerminalPkiSession_whenPublicKeyIsNull_shouldThrowACE)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;

    EXPECT_THROW(
        adapter.initTerminalPkiSession(nullptr), AsymmetricCryptoException);
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    updateTerminalPkiSession_whenAPDUsAreValid_shouldUpdateSignature)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;
    adapter.initTerminalPkiSession(cardPublicKey(ECC_KEY_VALID));

    /* First call, isRequest should be true */
    ASSERT_NO_THROW(adapter.updateTerminalPkiSession({1, 2, 3, 4, 5}));

    /* Second call, isRequest should be false */
    ASSERT_NO_THROW(adapter.updateTerminalPkiSession({6, 7, 8, 9, 10, 11}));
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    updateTerminalPkiSession_whenSessionNotInitialized_shouldThrowACE)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;

    EXPECT_THROW(
        adapter.updateTerminalPkiSession({1, 2, 3, 4, 5}),
        AsymmetricCryptoException);
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    updateTerminalPkiSession_whenRequestIsTooShort_shouldThrowACE)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;
    adapter.initTerminalPkiSession(cardPublicKey(ECC_KEY_VALID));

    EXPECT_THROW(
        adapter.updateTerminalPkiSession({1, 2, 3, 4}),
        AsymmetricCryptoException);
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    isCardPkiSessionValid_whenBothComponentsAreZero_shouldThrowACE)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;

    EXPECT_THROW(
        adapter.isCardPkiSessionValid(
            HexUtil::toByteArray(ZERO_VALUE + ZERO_VALUE)),
        AsymmetricCryptoException);
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    isCardPkiSessionValid_whenRComponentIsZero_shouldThrowACE)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;

    EXPECT_THROW(
        adapter.isCardPkiSessionValid(
            HexUtil::toByteArray(ZERO_VALUE + VALID_VALUE)),
        AsymmetricCryptoException);
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    isCardPkiSessionValid_whenSComponentIsZero_shouldThrowACE)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;

    EXPECT_THROW(
        adapter.isCardPkiSessionValid(
            HexUtil::toByteArray(VALID_VALUE + ZERO_VALUE)),
        AsymmetricCryptoException);
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    isCardPkiSessionValid_whenSessionNotInitialized_shouldThrowACE)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;

    EXPECT_THROW(
        adapter.isCardPkiSessionValid(
            HexUtil::toByteArray(test_vectors::SESSION_SIGNATURE)),
        AsymmetricCryptoException);
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    isCardPkiSessionValid_whenSignatureIsValid_shouldReturnTrue)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;
    adapter.initTerminalPkiSession(cardPublicKey(test_vectors::CARD_ECC_PUB));
    updateSessionWithTestApdus(adapter);

    ASSERT_TRUE(adapter.isCardPkiSessionValid(
        HexUtil::toByteArray(test_vectors::SESSION_SIGNATURE)));
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    isCardPkiSessionValid_whenSignatureIsAltered_shouldReturnFalse)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;
    adapter.initTerminalPkiSession(cardPublicKey(test_vectors::CARD_ECC_PUB));
    updateSessionWithTestApdus(adapter);

    std::vector<uint8_t> signature
        = HexUtil::toByteArray(test_vectors::SESSION_SIGNATURE);
    signature[40] ^= 0x01;

    ASSERT_FALSE(adapter.isCardPkiSessionValid(signature));
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    isCardPkiSessionValid_whenDataIsAltered_shouldReturnFalse)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;
    adapter.initTerminalPkiSession(cardPublicKey(test_vectors::CARD_ECC_PUB));
    /* One APDU pair less */
    adapter.updateTerminalPkiSession(
        HexUtil::toByteArray(test_vectors::APDU_0));
    adapter.updateTerminalPkiSession(
        HexUtil::toByteArray(test_vectors::APDU_1));

    ASSERT_FALSE(adapter.isCardPkiSessionValid(
        HexUtil::toByteArray(test_vectors::SESSION_SIGNATURE)));
}

TEST(
    AsymmetricCryptoCardTransactionManagerAdapterTest,
    isCardPkiSessionValid_whenOtherCardKey_shouldReturnFalse)
{
    AsymmetricCryptoCardTransactionManagerAdapter adapter;
    adapter.initTerminalPkiSession(cardPublicKey(ECC_KEY_VALID));
    updateSessionWithTestApdus(adapter);

    ASSERT_FALSE(adapter.isCardPkiSessionValid(
        HexUtil::toByteArray(test_vectors::SESSION_SIGNATURE)));
}
