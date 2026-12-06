package com.jeektools.update

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ManifestClientTest {
    private val sources = UpdateSources.forGitHubAndCnb(
        githubRepo = "tifish/JeekMusic",
        cnbRepo = "tifish-dev/JeekMusic",
        releaseTag = "latest",
        manifestFileName = "android-latest.json",
        apkFileName = "JeekMusic-android.apk",
    )

    @Test
    fun updateSourcesBuildsFixedCnbAndGitHubUrls() {
        assertEquals(2, sources.size)
        assertEquals("CNB", sources[0].name)
        assertEquals("https://cnb.cool/tifish-dev/JeekMusic/-/releases/download/latest/android-latest.json", sources[0].manifestUrl)
        assertEquals("https://cnb.cool/tifish-dev/JeekMusic/-/releases/download/latest/JeekMusic-android.apk", sources[0].apkUrl)
        assertEquals("GitHub", sources[1].name)
        assertEquals("https://github.com/tifish/JeekMusic/releases/download/latest/android-latest.json", sources[1].manifestUrl)
        assertEquals("https://github.com/tifish/JeekMusic/releases/download/latest/JeekMusic-android.apk", sources[1].apkUrl)
    }

    @Test
    fun parseManifestExtractsVersionAndFallbacks() {
        val info = ManifestClient.parseManifest(
            """{"version":310,"displayVersion":"v310","file":"JeekMusic-android.apk","size":12345,"sha256":"sha256:abcd","notes":"fix bug"}""",
            primaryApkUrl = sources[0].apkUrl,
            fallbackApkUrls = listOf(sources[1].apkUrl),
        )
        assertNotNull(info)
        assertEquals(310, info!!.versionCode)
        assertEquals("v310", info.versionName)
        assertEquals(12345L, info.sizeBytes)
        assertEquals("abcd", info.sha256)
        assertEquals("fix bug", info.notes)
        assertEquals(sources[0].apkUrl, info.apkUrl)
        assertEquals(listOf(sources[1].apkUrl), info.fallbackApkUrls)
    }

    @Test
    fun fetchLatestPrefersHigherVersionWithinGraceWindow() = runBlocking {
        val info = ManifestClient.fetchLatestFromSources(sources, { url ->
            if (url == sources[0].manifestUrl) {
                """{"version":305,"displayVersion":"v305","file":"JeekMusic-android.apk","size":10,"notes":"cnb"}"""
            } else {
                Thread.sleep(30)
                """{"version":306,"displayVersion":"v306","file":"JeekMusic-android.apk","size":20,"notes":"gh"}"""
            }
        }, graceMs = 300)

        assertNotNull(info)
        assertEquals(306, info!!.versionCode)
        assertEquals(sources[1].apkUrl, info.apkUrl)
        assertEquals(listOf(sources[0].apkUrl), info.fallbackApkUrls)
    }

    @Test
    fun fetchLatestFallsBackWhenOneSourceFails() = runBlocking {
        val info = ManifestClient.fetchLatestFromSources(sources, { url ->
            if (url == sources[1].manifestUrl) error("network down")
            """{"version":308,"file":"JeekMusic-android.apk","size":99,"notes":"ok"}"""
        }, graceMs = 100)

        assertNotNull(info)
        assertEquals(308, info!!.versionCode)
        assertEquals("v308", info.versionName)
        assertEquals(sources[0].apkUrl, info.apkUrl)
    }

    @Test
    fun fetchLatestReturnsNullWhenAllSourcesFail() = runBlocking {
        val info = ManifestClient.fetchLatestFromSources(sources, { error("offline") }, graceMs = 50)
        assertNull(info)
    }
}
