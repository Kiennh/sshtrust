import CryptoKit
import Foundation
import SSHTrustKit
import SSHTrustSEHelper

// Binary phụ cho CLI Go: xem SEHelper.swift. Không có cờ môi trường nào ảnh hưởng bản release.
let result = await SEHelper.run(
    args: Array(CommandLine.arguments.dropFirst()),
    secureEnclaveAvailable: SecureEnclave.isAvailable,
    readInput: SEHelper.readStandardInput,
    makeStore: { dir, reasons in
        SecureEnclaveKeyStore(storage: FileSecretStorage(directory: dir),
                              accessPolicy: SEHelper.accessPolicy(environment: ProcessInfo.processInfo.environment),
                              authenticationReasons: reasons)
    })
if !result.stdout.isEmpty { FileHandle.standardOutput.write(result.stdout) }
if !result.stderr.isEmpty { FileHandle.standardError.write(Data(result.stderr.utf8)) }
exit(result.exit)
