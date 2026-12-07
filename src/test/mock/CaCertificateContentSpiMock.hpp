/******************************************************************************
 * Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
 *                                                                            *
 * This program and the accompanying materials are made available under the   *
 * terms of the MIT License which is available at                             *
 * https://opensource.org/licenses/MIT.                                       *
 *                                                                            *
 * SPDX-License-Identifier: MIT                                               *
 ******************************************************************************/

#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include "gmock/gmock.h"

#include "keypop/calypso/crypto/asymmetric/certificate/spi/CaCertificateContentSpi.hpp"

using keypop::calypso::crypto::asymmetric::certificate::spi::
    CaCertificateContentSpi;
using keypop::calypso::crypto::asymmetric::certificate::spi::cpp::PublicKey;

class CaCertificateContentSpiMock final : public CaCertificateContentSpi {
public:
    MOCK_METHOD(
        (const std::shared_ptr<PublicKey>),
        getPublicKey,
        (),
        (const, override));
    MOCK_METHOD(
        (const std::vector<uint8_t>&),
        getPublicKeyReference,
        (),
        (const, override));
    MOCK_METHOD(uint64_t, getStartDate, (), (const, override));
    MOCK_METHOD(uint64_t, getEndDate, (), (const, override));
    MOCK_METHOD(bool, isAidCheckRequested, (), (const, override));
    MOCK_METHOD(bool, isAidTruncated, (), (const, override));
    MOCK_METHOD((const std::vector<uint8_t>&), getAid, (), (const, override));
    MOCK_METHOD(
        bool, isCaCertificatesAuthenticationAllowed, (), (const, override));
    MOCK_METHOD(
        bool, isCardCertificatesAuthenticationAllowed, (), (const, override));
};
