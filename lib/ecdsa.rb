require 'digest'


module EllipticCurve
    module Ecdsa
        def self.sign(message, privateKey, hashfunc=nil)
            curve = privateKey.curve
            if hashfunc.nil? then hashfunc = _defaultHash(curve) end
            byteMessage = hashfunc.call(message)
            numberMessage = Utils::Binary.numberFromByteString(byteMessage, curve.nBitLength)

            r, s, randSignPoint = 0, 0, nil
            kIterator = Utils::RandomInteger.rfc6979(byteMessage, privateKey.secret, curve, hashfunc)
            while r == 0 or s == 0
                randNum = kIterator.next
                randSignPoint = Math.multiplyGenerator(curve, randNum)
                r = randSignPoint.x % curve.n
                s = ((numberMessage + r * privateKey.secret) * (Math.inv(randNum, curve.n))) % curve.n
            end
            recoveryId = randSignPoint.y & 1
            if randSignPoint.y > curve.n
                recoveryId += 2
            end
            if s > curve.n / 2
                s = curve.n - s
                recoveryId ^= 1
            end

            return Signature.new(r, s, recoveryId)
        end

        def self.verify(message, signature, publicKey, hashfunc=nil)
            curve = publicKey.curve
            if hashfunc.nil? then hashfunc = _defaultHash(curve) end
            byteMessage = hashfunc.call(message)
            numberMessage = Utils::Binary.numberFromByteString(byteMessage, curve.nBitLength)

            r = signature.r
            s = signature.s

            if not (1 <= r and r <= curve.n - 1)
                return false
            end
            if not (1 <= s and s <= curve.n - 1)
                return false
            end
            if not curve.contains(publicKey.point)
                return false
            end
            inv = Math.inv(s, curve.n)
            v = Math.multiplyAndAdd(
                curve.g, (numberMessage * inv) % curve.n,
                publicKey.point, (r * inv) % curve.n,
                curve.n, curve.a, curve.p, curve,
            )
            if v.isAtInfinity
                return false
            end
            return v.x % curve.n == r
        end

        # The hash follows the curve's security level: SHA-384 for secp384r1, SHA-256 otherwise.
        def self._defaultHash(curve)
            if curve.oid == Curve::SECP384R1.oid then return lambda{ |x| Digest::SHA384.digest(x) } end
            return lambda{ |x| Digest::SHA256.digest(x) }
        end
        private_class_method :_defaultHash
    end
end
