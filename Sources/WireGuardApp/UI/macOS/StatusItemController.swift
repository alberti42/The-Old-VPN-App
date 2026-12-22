// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Cocoa

class StatusItemController {
    var tunnelsInOperation: [TunnelContainer] = [] {
        didSet {
            updateStatusItemImage()
        }
    }

    let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let statusBarImageWhenActive = NSImage(named: "StatusBarIcon")!
    private let statusBarImageWhenInactive = NSImage(named: "StatusBarIconDimmed")!

    /// One flap of the wings, from the resting position back to it.
    private let flapImages = [NSImage(named: "StatusBarIcon")!] + (1 ... 7).map { NSImage(named: "StatusBarIconFlap\($0)")! }
    private let flapDuration: TimeInterval = 0.6
    private var flapImageIndex = 0
    private var flapTimer: Timer?

    private var isConnecting: Bool {
        return tunnelsInOperation.contains { $0.status != .active && $0.status != .deactivating }
    }

    init() {
        updateStatusItemImage()
    }

    func updateStatusItemImage() {
        if isConnecting {
            startFlapping()
        } else if tunnelsInOperation.contains(where: { $0.status == .active }) {
            // If the wings are flapping, showNextFlapImage() completes the flap first.
            if flapTimer == nil {
                statusItem.button?.image = statusBarImageWhenActive
            }
        } else {
            stopFlapping()
            statusItem.button?.image = statusBarImageWhenInactive
        }
    }

    /// The wings flap until the tunnels are connected, and at least once, so
    /// that a connection made in less time than one flap is visible too.
    private func startFlapping() {
        guard flapTimer == nil else { return }
        statusItem.button?.image = flapImages[flapImageIndex]
        let timer = Timer(timeInterval: flapDuration / Double(flapImages.count), repeats: true) { [weak self] _ in
            self?.showNextFlapImage()
        }
        RunLoop.main.add(timer, forMode: .common)
        flapTimer = timer
    }

    private func showNextFlapImage() {
        flapImageIndex = (flapImageIndex + 1) % flapImages.count
        statusItem.button?.image = flapImages[flapImageIndex]
        if flapImageIndex == 0 && !isConnecting {
            stopFlapping()
        }
    }

    private func stopFlapping() {
        flapTimer?.invalidate()
        flapTimer = nil
        flapImageIndex = 0
    }
}
