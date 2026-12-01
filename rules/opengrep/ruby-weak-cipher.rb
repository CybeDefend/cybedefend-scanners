# Annotated test file for ruby-weak-cipher. Deliberately vulnerable: do not run.
require "openssl"

class Vault
  def ecb_string
    # ruleid: ruby-weak-cipher
    OpenSSL::Cipher.new("aes-256-ecb")
  end

  def ecb_upper
    # ruleid: ruby-weak-cipher
    OpenSSL::Cipher.new("AES-128-ECB")
  end

  def ecb_class
    # ruleid: ruby-weak-cipher
    OpenSSL::Cipher::AES.new(128, :ECB)
  end

  def des
    # ruleid: ruby-weak-cipher
    OpenSSL::Cipher.new("des-cbc")
  end

  def triple_des
    # ruleid: ruby-weak-cipher
    OpenSSL::Cipher.new("des-ede3-cbc")
  end

  def rc4
    # ruleid: ruby-weak-cipher
    OpenSSL::Cipher.new("rc4")
  end

  def aes_alias_is_cbc
    # ok: ruby-weak-cipher
    OpenSSL::Cipher.new("aes-128")
  end

  def gcm
    # ok: ruby-weak-cipher
    OpenSSL::Cipher.new("aes-256-gcm")
  end

  def cbc
    # ok: ruby-weak-cipher
    OpenSSL::Cipher.new("aes-256-cbc")
  end

  def class_cbc
    # ok: ruby-weak-cipher
    OpenSSL::Cipher::AES.new(256, :GCM)
  end

  def chacha
    # ok: ruby-weak-cipher
    OpenSSL::Cipher.new("chacha20-poly1305")
  end

  def from_config
    # ok: ruby-weak-cipher
    OpenSSL::Cipher.new(Rails.configuration.cipher_name)
  end
end
