// SupportedLanguageArTest.kt
// PGPony Android, 4.8.5: Arabic is in the language picker, an Arabic device
// resolves to it, and values-ar covers every translatable string with the same
// format arguments and all six Arabic plural forms.

package com.pgpony.android.i18n

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SupportedLanguageArTest {

    @Test
    fun `Arabic tags resolve to Arabic`() {
        assertEquals(SupportedLanguage.AR, SupportedLanguage.resolve("ar"))
        assertEquals(SupportedLanguage.AR, SupportedLanguage.resolve("ar-SA"))
        assertEquals(SupportedLanguage.AR, SupportedLanguage.resolve("ar_EG"))
        assertEquals(SupportedLanguage.AR, SupportedLanguage.resolve("ar-EG"))
    }

    private val stringRe = Regex("""<string name="([^"]+)"([^>]*)>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
    private val pluralsRe = Regex("""<plurals name="([^"]+)"[^>]*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
    private val itemRe = Regex("""<item quantity="([a-z]+)">(.*?)</item>""", RegexOption.DOT_MATCHES_ALL)
    private val argRe = Regex("""%(\d+\$)?[sd]""")

    private fun args(text: String) = argRe.findAll(text).map { it.value }.toSortedSet()

    // values/strings.xml carries example <string> lines inside its header comment.
    private fun read(path: String) =
        File(path).readText().replace(Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL), "")

    @Test
    fun `values-ar has every translatable string with the same format arguments`() {
        val en = read("src/main/res/values/strings.xml")
        val ar = read("src/main/res/values-ar/strings.xml")
        val arStrings = stringRe.findAll(ar).associate { it.groupValues[1] to it.groupValues[3] }
        for (m in stringRe.findAll(en)) {
            val (name, attrs, text) = m.destructured
            if (attrs.contains("translatable=\"false\"")) continue
            val translated = arStrings[name]
            assertTrue("$name is in values-ar", translated != null)
            assertEquals("format arguments of $name", args(text), args(translated!!))
        }
    }

    @Test
    fun `every Arabic plural has zero, one, two, few, many and other`() {
        val en = read("src/main/res/values/strings.xml")
        val ar = read("src/main/res/values-ar/strings.xml")
        val arPlurals = pluralsRe.findAll(ar).associate { it.groupValues[1] to it.groupValues[2] }
        for (m in pluralsRe.findAll(en)) {
            val name = m.groupValues[1]
            val enArgs = itemRe.findAll(m.groupValues[2]).flatMap { args(it.groupValues[2]) }.toSortedSet()
            val body = arPlurals[name]
            assertTrue("$name is in values-ar", body != null)
            val items = itemRe.findAll(body!!).associate { it.groupValues[1] to it.groupValues[2] }
            assertEquals(
                "plural forms of $name",
                setOf("zero", "one", "two", "few", "many", "other"),
                items.keys,
            )
            // "other" carries the same format arguments as English; the counted
            // forms may spell the number out ("مفتاحان") instead of using it.
            assertEquals("arguments of $name/other", enArgs, args(items.getValue("other")))
            for ((q, text) in items) {
                assertTrue(
                    "arguments of $name/$q",
                    enArgs.containsAll(args(text)),
                )
            }
        }
    }
}
