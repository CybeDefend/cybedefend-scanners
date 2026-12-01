# Annotated test file for ruby-rsa-weak-key-size. Deliberately vulnerable: do not run.
require "openssl"

class Keys
  def small
    # ruleid: ruby-rsa-weak-key-size
    OpenSSL::PKey::RSA.new(1024)
  end

  def tiny_generate
    # ruleid: ruby-rsa-weak-key-size
    OpenSSL::PKey::RSA.generate(512)
  end

  def with_exponent
    # ruleid: ruby-rsa-weak-key-size
    OpenSSL::PKey::RSA.new(1024, 65_537)
  end

  def enough
    # ok: ruby-rsa-weak-key-size
    OpenSSL::PKey::RSA.new(2048)
  end

  def strong
    # ok: ruby-rsa-weak-key-size
    OpenSSL::PKey::RSA.generate(4096)
  end

  def from_pem
    # ok: ruby-rsa-weak-key-size
    OpenSSL::PKey::RSA.new(File.read("key.pem"))
  end

  def from_setting
    # ok: ruby-rsa-weak-key-size
    OpenSSL::PKey::RSA.new(Rails.configuration.rsa_bits)
  end
end
