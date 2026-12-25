// SPDX-License-Identifier: MIT
// Copyright © 2026 Andrea Alberti. All Rights Reserved.

import UIKit

/// Edits the configuration of a tunnel as text, with its comments, which the
/// form does not show.
class TunnelTextEditViewController: UIViewController {

    weak var delegate: TunnelEditTableViewControllerDelegate?

    private let tunnelsManager: TunnelsManager
    private let tunnel: TunnelContainer

    private let textView: UITextView = {
        let textView = UITextView()
        textView.font = UIFontMetrics(forTextStyle: .footnote).scaledFont(for: .monospacedSystemFont(ofSize: 13, weight: .regular))
        textView.adjustsFontForContentSizeCategory = true
        textView.alwaysBounceVertical = true
        textView.textContainerInset = UIEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
        // The text contains keys: the keyboard must not change or learn them.
        textView.autocorrectionType = .no
        textView.autocapitalizationType = .none
        textView.spellCheckingType = .no
        textView.smartQuotesType = .no
        textView.smartDashesType = .no
        textView.smartInsertDeleteType = .no
        if #available(iOS 17.0, *) {
            textView.inlinePredictionType = .no
        }
        if #available(iOS 18.0, *) {
            textView.writingToolsBehavior = .none
        }
        return textView
    }()

    init(tunnelsManager: TunnelsManager, tunnel: TunnelContainer, tunnelConfiguration: TunnelConfiguration) {
        self.tunnelsManager = tunnelsManager
        self.tunnel = tunnel
        super.init(nibName: nil, bundle: nil)
        textView.text = tunnelConfiguration.asWgQuickConfig()
    }

    required init?(coder aDecoder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = tunnel.name
        navigationItem.rightBarButtonItem = UIBarButtonItem(barButtonSystemItem: .save, target: self, action: #selector(saveTapped))
        navigationItem.leftBarButtonItem = UIBarButtonItem(barButtonSystemItem: .cancel, target: self, action: #selector(cancelTapped))

        view.backgroundColor = .systemBackground
        view.addSubview(textView)
        textView.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            textView.topAnchor.constraint(equalTo: view.topAnchor),
            textView.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor),
            textView.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor),
            textView.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor)
        ])
    }

    @objc private func saveTapped() {
        let tunnelConfiguration: TunnelConfiguration
        do {
            tunnelConfiguration = try TunnelConfiguration(fromWgQuickConfig: textView.text, called: tunnel.name)
        } catch {
            if let error = error as? WireGuardAppError {
                ErrorPresenter.showErrorAlert(error: error, from: self)
            }
            return
        }
        tunnelsManager.modify(tunnel: tunnel, tunnelConfiguration: tunnelConfiguration) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                ErrorPresenter.showErrorAlert(error: error, from: self)
                return
            }
            self.dismiss(animated: true)
            self.delegate?.tunnelSaved(tunnel: self.tunnel)
        }
    }

    @objc private func cancelTapped() {
        dismiss(animated: true)
        delegate?.tunnelEditingCancelled()
    }
}
