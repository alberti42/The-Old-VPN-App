// SPDX-License-Identifier: MIT
// Copyright © 2026 Andrea Alberti. All Rights Reserved.

import Cocoa

/// Shown in the Manage Tunnels window when more than one tunnel is selected.
class SelectedTunnelsViewController: NSViewController {

    var onDeleteClicked: (() -> Void)?

    private let tunnelsManager: TunnelsManager
    private var tunnels = [TunnelContainer]()
    private var observationTokens = [AnyObject]()

    private let label = NSTextField(labelWithString: "")
    private let activateButton = NSButton(title: tr("macButtonActivateSelected"), target: nil, action: #selector(activateClicked))
    private let deactivateButton = NSButton(title: tr("macButtonDeactivateSelected"), target: nil, action: #selector(deactivateClicked))
    private let deleteButton = NSButton(title: tr("macButtonDeleteSelected"), target: nil, action: #selector(deleteClicked))

    init(tunnelsManager: TunnelsManager) {
        self.tunnelsManager = tunnelsManager
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func loadView() {
        let buttons = [activateButton, deactivateButton, deleteButton]
        buttons.forEach { $0.target = self }

        let stackView = NSStackView(views: [label] + buttons)
        stackView.orientation = .vertical
        stackView.spacing = 10
        stackView.setCustomSpacing(16, after: label)
        stackView.setCustomSpacing(24, after: deactivateButton)

        let view = NSView()
        view.addSubview(stackView)
        stackView.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            stackView.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            stackView.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            activateButton.widthAnchor.constraint(equalTo: deactivateButton.widthAnchor),
            deleteButton.widthAnchor.constraint(equalTo: deactivateButton.widthAnchor),
            view.widthAnchor.constraint(greaterThanOrEqualToConstant: 320),
            view.heightAnchor.constraint(greaterThanOrEqualToConstant: 180)
        ])
        self.view = view
    }

    func setTunnels(_ tunnels: [TunnelContainer]) {
        self.tunnels = tunnels
        label.stringValue = tr(format: "macSelectedTunnels (%d)", tunnels.count)
        observationTokens = tunnels.flatMap { tunnel -> [AnyObject] in
            return [
                tunnel.observe(\.status) { [weak self] _, _ in self?.updateButtons() },
                tunnel.observe(\.isActivateOnDemandEnabled) { [weak self] _, _ in self?.updateButtons() },
                tunnel.observe(\.hasOnDemandRules) { [weak self] _, _ in self?.updateButtons() }
            ]
        }
        updateButtons()
    }

    private func updateButtons() {
        activateButton.isEnabled = tunnels.contains { $0.canBeSwitchedOn }
        deactivateButton.isEnabled = tunnels.contains { $0.canBeSwitchedOff }
    }

    @objc private func activateClicked() {
        tunnelsManager.switchOn(tunnels)
    }

    @objc private func deactivateClicked() {
        tunnelsManager.switchOff(tunnels)
    }

    @objc private func deleteClicked() {
        onDeleteClicked?()
    }
}
