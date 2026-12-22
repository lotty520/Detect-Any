package com.detectany.data.signature

import javax.security.auth.x500.X500Principal
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SystemCaProfilesTest {
    private val profiles = BundledSignatureDb.db.systemCas
    private val identity = "OU=https://reqable.com/+CN=Reqable CA (Test\\, 123),O=Reqable\\, LLC,C=CN"

    @Test fun compositeIdentityAndNearMisses() {
        val matcher = SystemCaProfiles(profiles)
        assertEquals("reqable", matcher.match(X500Principal(identity)))
        assertEquals("reqable", matcher.match(X500Principal("CN=Reqable CA,O=Reqable\\, LLC,OU=https://reqable.com/")))
        for (dn in listOf(
            identity.replace("Reqable CA", "Reqable CA Test"),
            identity.replace("LLC", "Example"),
            identity.replace("reqable.com", "reqable.com.example"),
            "CN=Reqable CA", "CN=Other,$identity",
        )) assertNull(matcher.match(X500Principal(dn)))
        assertNull(SystemCaProfiles(profiles + profiles.first().copy(framework = "ambiguous")).match(X500Principal(identity)))
    }

    @Test fun proxyProfilesRequireTheirOwnAttributeCombination() {
        val matcher = SystemCaProfiles(profiles)
        val cases = mapOf(
            "charles" to "CN=Charles Proxy CA (Test\\, Host),O=XK72 Ltd,OU=https://charlesproxy.com/ssl",
            "burp" to "CN=PortSwigger CA,OU=PortSwigger CA,O=PortSwigger",
            "fiddler" to "CN=DO_NOT_TRUST_FiddlerRoot,O=DO_NOT_TRUST,OU=Created by http://www.fiddler2.com",
            "mitmproxy" to "CN=mitmproxy,O=mitmproxy",
            "httptoolkit" to "CN=HTTP Toolkit CA,C=XX,O=HTTP Toolkit CA",
        )
        for ((profile, dn) in cases) {
            assertEquals(profile, matcher.match(X500Principal(dn)))
            assertNull(matcher.match(X500Principal("OU=Unexpected,$dn")))
            assertNull(matcher.match(X500Principal(dn.replace(",O=", ",O=Other-"))))
            assertNull(matcher.match(X500Principal("CN=Duplicate,$dn")))
        }
        for (dn in listOf("CN=mitmproxy,O=mitmproxy,OU=", "CN=mitmproxy (test),O=mitmproxy",
            "CN=mitmproxy,O=mitmproxy,OU=one,OU=two", "CN=PortSwigger CA,O=PortSwigger",
            "CN=HTTP Toolkit CA,O=mitmproxy", "CN=mitmproxy")) {
            assertNull(matcher.match(X500Principal(dn)))
        }
    }

    @Test fun oldPayloadAndDeltas() {
        val legacy = BundledSignatureDb.json.decodeFromString(SignatureDb.serializer(), """{"version":20}""")
        assertTrue(legacy.systemCas.isEmpty())
        assertEquals("""{"version":20}""", BundledSignatureDb.json.encodeToString(SignatureDb.serializer(), legacy))
        val current = BundledSignatureDb.db
        val roundTrip = BundledSignatureDb.json.encodeToString(SignatureDb.serializer(), current)
        assertEquals(profiles, BundledSignatureDb.json.decodeFromString(SignatureDb.serializer(), roundTrip).systemCas)
        val version = current.version + 1
        val store = SignatureStore()
        assertEquals(profiles, store.merge(current, SignatureDb(version), version).systemCas)
        val replacement = profiles.first().copy(commonName = "Updated")
        val merged = store.merge(current, SignatureDb(version, systemCas = listOf(replacement)), version)
        assertEquals(replacement, merged.systemCas.single { it.framework == replacement.framework })
    }
}
