// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

/// The English strings. The translations lack the strings that this fork added.
private let baseBundle = Bundle.main.path(forResource: "Base", ofType: "lproj").flatMap { Bundle(path: $0) }

func tr(_ key: String) -> String {
    let baseString = baseBundle?.localizedString(forKey: key, value: nil, table: nil)
    return Bundle.main.localizedString(forKey: key, value: baseString, table: nil)
}

func tr(format: String, _ arguments: CVarArg...) -> String {
    return String(format: tr(format), arguments: arguments)
}
