package com.v2ray.ang.handler

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class UpdateCheckerVersionTest {

    @Test
    fun comparesChainSuffixedVersionsWithoutThrowing() {
        assertEquals(0, UpdateCheckerManager.compareVersions("2.4.3-chain.1", "2.4.3-chain.1"))
        assertTrue(UpdateCheckerManager.compareVersions("2.4.3-chain.2", "2.4.3-chain.1") > 0)
        assertTrue(UpdateCheckerManager.compareVersions("2.4.3-chain.10", "2.4.3-chain.2") > 0)
        assertTrue(UpdateCheckerManager.compareVersions("2.4.4-chain.1", "2.4.3-chain.9") > 0)
        assertTrue(UpdateCheckerManager.compareVersions("2.4.3-chain.1", "2.4.3") > 0)
        assertTrue(UpdateCheckerManager.compareVersions("2.4.3", "2.4.3-chain.1") < 0)
    }
}
