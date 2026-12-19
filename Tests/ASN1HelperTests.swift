import Foundation
import Testing
@testable import CodeSignKit

@Suite
struct ASN1HelperTests {
    @Test
    func rejectsInvalidLengths() {
        let negativeLength = Data([0x30, 0x88, 0x80, 0, 0, 0, 0, 0, 0, 0])
        let overflowingEnd = Data([0x30, 0x88, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        let overflowingLength = Data([0x30, 0x89, 0x01, 0, 0, 0, 0, 0, 0, 0, 0])

        #expect(ASN1Helper.parseTLV(from: negativeLength) == nil)
        #expect(ASN1Helper.parseTLV(from: overflowingEnd) == nil)
        #expect(ASN1Helper.parseTLV(from: overflowingLength) == nil)
        #expect(ASN1Helper.parseTLV(from: Data([0x30, 0x82, 0x01])) == nil)
        #expect(ASN1Helper.parseTLV(from: Data([0x30, 0x80])) == nil)
        #expect(ASN1Helper.parseTLV(from: Data([0x30, 0x01])) == nil)
        #expect(ASN1Helper.parseTLV(from: Data([0x30, 0x00]), at: -1) == nil)
    }

    @Test
    func parsesValidLongLength() throws {
        let payload = Data(repeating: 0xAB, count: 128)
        let encoded = Data([0x04, 0x81, 0x80]) + payload
        let tlv = try #require(ASN1Helper.parseTLV(from: encoded))
        #expect(tlv.tag == 0x04)
        #expect(tlv.value == payload)
        #expect(tlv.totalLength == encoded.count)
    }

    @Test
    func parsesDataSliceAndRelativeOffset() throws {
        let encoded = Data([0xFF, 0x02, 0x01, 0x2A, 0x05, 0x00])
        let slice = encoded.dropFirst()
        let children = ASN1Helper.parseSequenceChildren(from: slice)
        #expect(children.count == 2)
        #expect(children.first?.rawDER == Data([0x02, 0x01, 0x2A]))
        let tlv = try #require(ASN1Helper.parseTLV(from: slice, at: 3))
        #expect(tlv.tag == 0x05)
        #expect(tlv.value.isEmpty)
        #expect(tlv.totalLength == 2)
    }
}
