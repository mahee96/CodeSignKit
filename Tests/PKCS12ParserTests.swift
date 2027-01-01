import Testing
import Foundation
@testable import CodeSignKit

@Suite
struct PKCS12ParserTests {

    @Test
    func wrongPasswordRejectedByMAC() throws {
        let (p12Data, _, _) = try TestFixtures.createSelfSignedP12(password: "correct-password")

        let parser = try PKCS12Parser(p12Data: p12Data, password: "correct-password")
        #expect(parser.leafCertificate != nil)
        #expect(parser.rsaPrivateKey != nil)

        for i in 0..<300 {
            #expect(throws: CodeSignerError.self) {
                _ = try PKCS12Parser(p12Data: p12Data, password: "wrong-\(i)")
            }
        }
    }

    @Test
    func emptyPasswordP12() throws {
        let (p12Data, _, _) = try TestFixtures.createSelfSignedP12(password: "")

        let parser = try PKCS12Parser(p12Data: p12Data, password: "")
        #expect(parser.leafCertificate != nil)
        #expect(parser.rsaPrivateKey != nil)

        #expect(throws: CodeSignerError.self) {
            _ = try PKCS12Parser(p12Data: p12Data, password: "not-empty")
        }
    }

    @Test
    func unencryptedBuilderP12WithoutMAC() throws {
        let (p12Data, _, _) = try TestFixtures.createSelfSignedP12(password: "test")
        let parsed = try PKCS12Parser(p12Data: p12Data, password: "test")
        let certDER = try #require(parsed.leafCertificate?.rawDER)
        let keyDER = try #require(parsed.privateKeyDER)

        let unencrypted = try PKCS12Builder.build(certificateDER: certDER, privateKeyDER: keyDER)
        let reparsed = try PKCS12Parser(p12Data: unencrypted, password: "")
        #expect(reparsed.leafCertificate?.rawDER == certDER)
        #expect(reparsed.rsaPrivateKey != nil)
    }
}
