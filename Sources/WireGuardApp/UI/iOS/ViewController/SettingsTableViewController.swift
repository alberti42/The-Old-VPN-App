// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import UIKit
import os.log

class SettingsTableViewController: UITableViewController {

    enum SettingsFields {
        case iosAppVersion
        case goBackendVersion
        case onDemand(ActivateOnDemandViewModel.OnDemandField)
        case exportZipArchive
        case viewLog

        var localizedUIString: String {
            switch self {
            case .iosAppVersion: return tr("settingsVersionKeyWireGuardForIOS")
            case .goBackendVersion: return tr("settingsVersionKeyWireGuardGoBackend")
            case .onDemand(let field): return field.localizedUIString
            case .exportZipArchive: return tr("settingsExportZipButtonTitle")
            case .viewLog: return tr("settingsViewLogButtonTitle")
            }
        }
    }

    var settingsFieldsBySection: [[SettingsFields]] {
        return [
            [.iosAppVersion, .goBackendVersion],
            [.onDemand(.nonWiFiInterface), .onDemand(.wiFiInterface)] + (onDemandViewModel.isWiFiInterfaceEnabled ? [.onDemand(.ssid)] : []),
            [.exportZipArchive],
            [.viewLog]
        ]
    }

    let tunnelsManager: TunnelsManager?
    private var onDemandViewModel: ActivateOnDemandViewModel

    init(tunnelsManager: TunnelsManager?) {
        self.tunnelsManager = tunnelsManager
        onDemandViewModel = ActivateOnDemandViewModel(option: tunnelsManager?.onDemandOption ?? .off)
        super.init(style: .grouped)
    }

    required init?(coder aDecoder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = tr("settingsViewTitle")
        navigationItem.rightBarButtonItem = UIBarButtonItem(barButtonSystemItem: .done, target: self, action: #selector(doneTapped))

        tableView.estimatedRowHeight = 44
        tableView.rowHeight = UITableView.automaticDimension

        tableView.register(KeyValueCell.self)
        tableView.register(ButtonCell.self)
        tableView.register(SwitchCell.self)
        tableView.register(ChevronCell.self)
    }

    @objc func doneTapped() {
        dismiss(animated: true, completion: nil)
    }

    func exportConfigurationsAsZipFile(sourceView: UIView) {
        PrivateDataConfirmation.confirmAccess(to: tr("iosExportPrivateData")) { [weak self] in
            guard let self = self else { return }
            guard let tunnelsManager = self.tunnelsManager else { return }
            guard let destinationDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else { return }

            let destinationURL = destinationDir.appendingPathComponent("tunnels-export.zip")
            _ = FileManager.deleteFile(at: destinationURL)

            let count = tunnelsManager.numberOfTunnels()
            let tunnelConfigurations = (0 ..< count).compactMap { tunnelsManager.tunnel(at: $0).tunnelConfiguration }
            ZipExporter.exportConfigFiles(tunnelConfigurations: tunnelConfigurations, to: destinationURL) { [weak self] error in
                if let error = error {
                    ErrorPresenter.showErrorAlert(error: error, from: self)
                    return
                }

                let fileExportVC = UIDocumentPickerViewController(url: destinationURL, in: .exportToService)
                self?.present(fileExportVC, animated: true, completion: nil)
            }
        }
    }

    func presentLogView() {
        let logVC = LogViewController()
        navigationController?.pushViewController(logVC, animated: true)

    }

    private func saveOnDemandOption() {
        tunnelsManager?.setOnDemandOption(onDemandViewModel.toOnDemandOption()) { [weak self] error in
            guard let self = self, let error = error else { return }
            ErrorPresenter.showErrorAlert(error: error, from: self)
            self.onDemandViewModel = ActivateOnDemandViewModel(option: self.tunnelsManager?.onDemandOption ?? .off)
            self.tableView.reloadData()
        }
    }
}

extension SettingsTableViewController {
    override func numberOfSections(in tableView: UITableView) -> Int {
        return settingsFieldsBySection.count
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return settingsFieldsBySection[section].count
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch section {
        case 0:
            return tr("settingsSectionTitleAbout")
        case 1:
            return tr("tunnelSectionTitleOnDemand")
        case 2:
            return tr("settingsSectionTitleExportConfigurations")
        case 3:
            return tr("settingsSectionTitleTunnelLog")
        default:
            return nil
        }
    }

    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? {
        return section == 1 ? tr("settingsOnDemandFooter") : nil
    }

    override func tableView(_ tableView: UITableView, willSelectRowAt indexPath: IndexPath) -> IndexPath? {
        guard case .onDemand(.ssid) = settingsFieldsBySection[indexPath.section][indexPath.row] else { return nil }
        return indexPath
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let ssidOptionVC = SSIDOptionEditTableViewController(option: onDemandViewModel.ssidOption, ssids: onDemandViewModel.selectedSSIDs)
        ssidOptionVC.delegate = self
        navigationController?.pushViewController(ssidOptionVC, animated: true)
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let field = settingsFieldsBySection[indexPath.section][indexPath.row]
        switch field {
        case .iosAppVersion:
            var appVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown version"
            if let appBuild = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String {
                appVersion += " (\(appBuild))"
            }
            return keyValueCell(at: indexPath, key: field.localizedUIString, value: appVersion)
        case .goBackendVersion:
            return keyValueCell(at: indexPath, key: field.localizedUIString, value: WIREGUARD_GO_VERSION)
        case .onDemand(.ssid):
            let cell: ChevronCell = tableView.dequeueReusableCell(for: indexPath)
            cell.message = field.localizedUIString
            cell.detailMessage = onDemandViewModel.localizedSSIDDescription
            return cell
        case .onDemand(let onDemandField):
            let cell: SwitchCell = tableView.dequeueReusableCell(for: indexPath)
            cell.message = field.localizedUIString
            cell.isOn = onDemandViewModel.isEnabled(field: onDemandField)
            cell.onSwitchToggled = { [weak self] isOn in
                self?.setOnDemand(onDemandField, isEnabled: isOn, section: indexPath.section)
            }
            return cell
        case .exportZipArchive:
            let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
            cell.buttonText = field.localizedUIString
            cell.onTapped = { [weak self] in
                self?.exportConfigurationsAsZipFile(sourceView: cell.button)
            }
            return cell
        case .viewLog:
            let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
            cell.buttonText = field.localizedUIString
            cell.onTapped = { [weak self] in
                self?.presentLogView()
            }
            return cell
        }
    }

    private func keyValueCell(at indexPath: IndexPath, key: String, value: String) -> UITableViewCell {
        let cell: KeyValueCell = tableView.dequeueReusableCell(for: indexPath)
        cell.copyableGesture = false
        cell.key = key
        cell.value = value
        return cell
    }

    private func setOnDemand(_ field: ActivateOnDemandViewModel.OnDemandField, isEnabled: Bool, section: Int) {
        onDemandViewModel.setEnabled(field: field, isEnabled: isEnabled)
        if field == .wiFiInterface {
            let ssidIndexPath = IndexPath(row: 2, section: section)
            if isEnabled {
                tableView.insertRows(at: [ssidIndexPath], with: .fade)
            } else {
                tableView.deleteRows(at: [ssidIndexPath], with: .fade)
            }
        }
        saveOnDemandOption()
    }
}

extension SettingsTableViewController: SSIDOptionEditTableViewControllerDelegate {
    func ssidOptionSaved(option: ActivateOnDemandViewModel.OnDemandSSIDOption, ssids: [String]) {
        onDemandViewModel.selectedSSIDs = ssids
        onDemandViewModel.ssidOption = option
        onDemandViewModel.fixSSIDOption()
        tableView.reloadData()
        saveOnDemandOption()
    }
}
