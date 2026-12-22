// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

/// Bundle holding the development-language (English) strings, used when the
/// current language lacks a translation, so that a missing translation shows
/// the English text instead of the raw key.
private let fallbackBundle: Bundle? = {
    for name in ["Base", "en"] {
        if let path = Bundle.main.path(forResource: name, ofType: "lproj"), let bundle = Bundle(path: path) {
            return bundle
        }
    }
    return nil
}()

private let missingTranslationMarker = "\u{0}__missing_translation__"

private func localizedString(_ key: String) -> String {
    let value = Bundle.main.localizedString(forKey: key, value: missingTranslationMarker, table: nil)
    if value != missingTranslationMarker {
        return value
    }
    return fallbackBundle?.localizedString(forKey: key, value: key, table: nil) ?? key
}

func tr(_ key: String) -> String {
    return localizedString(key)
}

func tr(format: String, _ arguments: CVarArg...) -> String {
    return String(format: localizedString(format), arguments: arguments)
}
