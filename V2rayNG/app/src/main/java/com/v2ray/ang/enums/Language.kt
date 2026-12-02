package com.v2ray.ang.enums

import androidx.core.os.LocaleListCompat
import java.util.Locale

enum class Language(val code: String, val languageTag: String) {
    AUTO("auto", ""),
    ENGLISH("en", "en"),
    CHINA("zh-rCN", "zh-CN"),
    TRADITIONAL_CHINESE("zh-rTW", "zh-TW"),
    HINDI("hi", "hi"),
    SPANISH("es", "es"),
    ARABIC("ar", "ar"),
    FRENCH("fr", "fr"),
    BANGLA("bn", "bn"),
    PORTUGUESE_BR("pt-rBR", "pt-BR"),
    RUSSIAN("ru", "ru"),
    INDONESIAN("in", "id"),
    VIETNAMESE("vi", "vi"),
    PERSIAN("fa", "fa"),
    AZERBAIJANI("az", "az"),
    BAKHTIARI("bqi-rIR", "bqi-IR");

    val locale: Locale?
        get() = languageTag.takeIf { it.isNotEmpty() }?.let(Locale::forLanguageTag)

    fun toLocaleList(): LocaleListCompat =
        if (languageTag.isEmpty()) {
            LocaleListCompat.getEmptyLocaleList()
        } else {
            LocaleListCompat.forLanguageTags(languageTag)
        }

    companion object {
        fun fromCode(code: String): Language {
            return entries.find { it.code == code } ?: AUTO
        }

        fun fromLanguageTag(languageTag: String?): Language {
            if (languageTag.isNullOrBlank()) return AUTO

            val locale = Locale.forLanguageTag(languageTag)
            return when (locale.language) {
                "en" -> ENGLISH
                "zh" -> if (
                    locale.script == "Hant" || locale.country in setOf("TW", "HK", "MO")
                ) {
                    TRADITIONAL_CHINESE
                } else {
                    CHINA
                }
                "hi" -> HINDI
                "es" -> SPANISH
                "ar" -> ARABIC
                "fr" -> FRENCH
                "bn" -> BANGLA
                "pt" -> PORTUGUESE_BR
                "ru" -> RUSSIAN
                "id", "in" -> INDONESIAN
                "vi" -> VIETNAMESE
                "fa" -> PERSIAN
                "az" -> AZERBAIJANI
                "bqi" -> BAKHTIARI
                else -> AUTO
            }
        }
    }
}
