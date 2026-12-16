require_relative '../test_helper'

describe "secp384r1 (P-384)" do
    rfcX = 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
    rfcUx = 0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13
    rfcUy = 0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720
    rfcSignatures = {
        "sample" => [
            0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46,
            0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8,
        ],
        "test" => [
            0x8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB,
            0xDDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5,
        ],
    }
    curve = EllipticCurve::Curve::SECP384R1
    sha256 = lambda { |x| Digest::SHA256.digest(x) }
    sha384 = lambda { |x| Digest::SHA384.digest(x) }
    sha512 = lambda { |x| Digest::SHA512.digest(x) }
    read = lambda { |name| EllipticCurve::Utils::File.read("test/files/#{name}") }
    privateKey = lambda { EllipticCurve::PrivateKey.fromPem(read.call("p384PrivateKey.pem")) }
    publicKey = lambda { EllipticCurve::PublicKey.fromPem(read.call("p384PublicKey.pem")) }
    message = read.call("message.txt")

    it 'S1 verifies an OpenSSL signature with the default hash' do
        signature = EllipticCurve::Signature.fromDer(read.call("p384SignatureDer.txt"))
        expect(EllipticCurve::Ecdsa.verify(message, signature, publicKey.call)).must_equal true
    end

    it 'S2 verifies an OpenSSL SHA-512 signature' do
        signature = EllipticCurve::Signature.fromDer(read.call("p384Sha512SignatureDer.txt"))
        expect(EllipticCurve::Ecdsa.verify(message, signature, publicKey.call, sha512)).must_equal true
    end

    it 'S3 parses and serializes an OpenSSL private key' do
        key = privateKey.call
        expect(key.curve).must_equal curve
        expect(key.curve.name).must_equal "secp384r1"
        der = key.toDer
        expect(der.bytesize).must_equal 167
        expect(der.bytes[0, 2]).must_equal [0x30, 0x81]
        expect(EllipticCurve::PrivateKey.fromPem(key.toPem).secret).must_equal key.secret
    end

    it 'S4 derives the public key' do
        derived = privateKey.call.publicKey.point
        expect(derived.x).must_equal publicKey.call.point.x
        expect(derived.y).must_equal publicKey.call.point.y
    end

    it 'S5 round-trips and rejects a changed message' do
        signature = EllipticCurve::Ecdsa.sign(message, privateKey.call)
        expect(EllipticCurve::Ecdsa.verify(message, signature, publicKey.call)).must_equal true
        expect(EllipticCurve::Ecdsa.verify(message[0..-2] + (message[-1] == "a" ? "b" : "a"), signature, publicKey.call)).must_equal false
        _(signature.s).must_be :<=, curve.n / 2
    end

    it 'S6 defaults to SHA-384' do
        signature = EllipticCurve::Ecdsa.sign(message, privateKey.call)
        expect(EllipticCurve::Ecdsa.verify(message, signature, publicKey.call, sha384)).must_equal true
        expect(EllipticCurve::Ecdsa.verify(message, signature, publicKey.call, sha256)).must_equal false
    end

    it 'S7 signs and verifies with explicit SHA-256' do
        signature = EllipticCurve::Ecdsa.sign(message, privateKey.call, sha256)
        expect(EllipticCurve::Ecdsa.verify(message, signature, publicKey.call, sha256)).must_equal true
    end

    it 'S8 matches RFC 6979 A.2.6' do
        key = EllipticCurve::PrivateKey.new(curve, rfcX)
        expect(key.publicKey.point.x).must_equal rfcUx
        expect(key.publicKey.point.y).must_equal rfcUy
        rfcSignatures.each do |text, (r, s)|
            expect(EllipticCurve::Ecdsa.verify(text, EllipticCurve::Signature.new(r, s), key.publicKey, sha384)).must_equal true
            expect(EllipticCurve::Ecdsa.verify(text, EllipticCurve::Signature.new(r, s + 1), key.publicKey, sha384)).must_equal false
        end
    end

    it 'S9 round-trips a compressed key' do
        key = publicKey.call
        restored = EllipticCurve::PublicKey.fromCompressed(key.toCompressed, curve)
        expect(restored.point.x).must_equal key.point.x
        expect(restored.point.y).must_equal key.point.y
    end

    it 'S10 returns false for another curve instead of raising' do
        k1Key = EllipticCurve::PrivateKey.new.publicKey
        p384Signature = EllipticCurve::Ecdsa.sign(message, privateKey.call)
        expect(EllipticCurve::Ecdsa.verify(message, p384Signature, k1Key)).must_equal false
        k1Signature = EllipticCurve::Signature.fromDer(read.call("signatureDer.txt"))
        expect(EllipticCurve::Ecdsa.verify(message, k1Signature, publicKey.call)).must_equal false
        p256Signature = EllipticCurve::Signature.fromDer(read.call("p256SignatureDer.txt"))
        expect(EllipticCurve::Ecdsa.verify(message, p256Signature, publicKey.call)).must_equal false
    end

    it 'S11 rejects out-of-range scalars' do
        valid = EllipticCurve::Ecdsa.sign(message, privateKey.call)
        [[0, valid.s], [valid.r, 0], [curve.n, valid.s], [valid.r, curve.n]].each do |r, s|
            expect(EllipticCurve::Ecdsa.verify(message, EllipticCurve::Signature.new(r, s), publicKey.call)).must_equal false
        end
    end

    it 'S12 rejects invalid points' do
        point = publicKey.call.point
        pad = lambda { |n| EllipticCurve::Utils::Binary.hexFromInt(n).rjust(96, "0") }
        error = expect {
            EllipticCurve::PublicKey.fromString(pad.call(curve.g.x) + pad.call(curve.g.y + 1), curve)
        }.must_raise Exception
        expect(error.message).must_match(/is not valid for curve secp384r1/)
        pem = EllipticCurve::PublicKey.new(point, EllipticCurve::Curve::SECP256K1).toPem
        error = expect { EllipticCurve::PublicKey.fromPem(pem) }.must_raise Exception
        expect(error.message).must_match(/is not valid for curve secp256k1/)
    end

    it 'S13 handles every DER length class' do
        ["p384SignatureDer.txt", "p384SignatureDer101.txt", "p384SignatureDer102.txt", "p384SignatureDer103.txt"].each do |name|
            der = read.call(name)
            signature = EllipticCurve::Signature.fromDer(der)
            expect(EllipticCurve::Ecdsa.verify(message, signature, publicKey.call)).must_equal true
            expect(signature.toDer.b).must_equal der.b
        end
    end

    it 'S16 uses nonces and keys sized to the 384-bit order' do
        key = privateKey.call
        widths = (1..16).map do
            signature = EllipticCurve::Ecdsa.sign(message, key)
            z = EllipticCurve::Utils::Binary.numberFromByteString(sha384.call(message), curve.nBitLength)
            k = (EllipticCurve::Math.inv(signature.s, curve.n) * (z + signature.r * key.secret)) % curve.n
            [k.bit_length, (curve.n - k).bit_length].min
        end
        _(widths.min).must_be :>=, 320
        secrets = (1..16).map { EllipticCurve::PrivateKey.new(curve).secret }
        _(secrets.map(&:bit_length).max).must_be :>, 256
    end

    it 'S17 is hedged' do
        key = privateKey.call
        first = EllipticCurve::Ecdsa.sign(message, key)
        second = EllipticCurve::Ecdsa.sign(message, key)
        expect(first.toDer).wont_equal second.toDer
    end

    it 'S18 looks the curve up by OID and alias' do
        expect(EllipticCurve::Curve.getbyOid([1, 3, 132, 0, 34])).must_equal curve
        expect(EllipticCurve::Curve::P384).must_equal curve
        expect(curve.nistName).must_equal "P-384"
    end

    it 'test_nist_names' do
        expect(EllipticCurve::Curve::P256.nistName).must_equal "P-256"
        expect(EllipticCurve::Curve::P384.nistName).must_equal "P-384"
    end

    it 'S20a keys the default hash on the OID, not the curve object' do
        # Not registered on purpose: registering would mutate the global registry.
        own = EllipticCurve::Curve::CurveFp.new(curve.a, curve.b, curve.p, curve.n, curve.g.x, curve.g.y, "secp384r1", [1, 3, 132, 0, 34])
        key = EllipticCurve::PrivateKey.new(own)
        signature = EllipticCurve::Ecdsa.sign(message, key)
        expect(EllipticCurve::Ecdsa.verify(message, signature, key.publicKey, sha384)).must_equal true
        expect(EllipticCurve::Ecdsa.verify(message, signature, key.publicKey, sha256)).must_equal false
        expect(EllipticCurve::Ecdsa.verify(message, signature, key.publicKey)).must_equal true
    end

    it 'S20b keeps SHA-256 for a caller-built curve with no OID' do
        k1 = EllipticCurve::Curve::SECP256K1
        own = EllipticCurve::Curve::CurveFp.new(k1.a, k1.b, k1.p, k1.n, k1.g.x, k1.g.y, "secp256k1", nil)
        key = EllipticCurve::PrivateKey.new(own)
        signature = EllipticCurve::Ecdsa.sign(message, key)
        expect(EllipticCurve::Ecdsa.verify(message, signature, key.publicKey)).must_equal true
        expect(EllipticCurve::Ecdsa.verify(message, signature, key.publicKey, sha256)).must_equal true
    end
end

describe "prime256v1 (P-256) and existing defaults" do
    read = lambda { |name| EllipticCurve::Utils::File.read("test/files/#{name}") }
    message = read.call("message.txt")
    sha256 = lambda { |x| Digest::SHA256.digest(x) }

    it 'S15 keeps SHA-256 for secp256k1 and prime256v1' do
        [EllipticCurve::Curve::SECP256K1, EllipticCurve::Curve::PRIME256V1].each do |curve|
            key = EllipticCurve::PrivateKey.new(curve)
            signature = EllipticCurve::Ecdsa.sign(message, key)
            expect(EllipticCurve::Ecdsa.verify(message, signature, key.publicKey, sha256)).must_equal true
        end
    end

    it 'S19 supports prime256v1 with OpenSSL files' do
        key = EllipticCurve::PrivateKey.fromPem(read.call("p256PrivateKey.pem"))
        publicKey = EllipticCurve::PublicKey.fromPem(read.call("p256PublicKey.pem"))
        expect(key.curve).must_equal EllipticCurve::Curve::PRIME256V1
        expect(key.publicKey.point.x).must_equal publicKey.point.x
        expect(key.publicKey.point.y).must_equal publicKey.point.y
        signature = EllipticCurve::Signature.fromDer(read.call("p256SignatureDer.txt"))
        expect(EllipticCurve::Ecdsa.verify(message, signature, publicKey)).must_equal true
        expect(EllipticCurve::PrivateKey.fromPem(key.toPem).secret).must_equal key.secret
        fresh = EllipticCurve::PrivateKey.new(EllipticCurve::Curve::PRIME256V1)
        signature = EllipticCurve::Ecdsa.sign(message, fresh)
        expect(EllipticCurve::Ecdsa.verify(message, signature, fresh.publicKey)).must_equal true
    end
end
