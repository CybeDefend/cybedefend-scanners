# Annotated test file for ruby-weak-password-hash. Deliberately vulnerable: do not run.
require "digest"
require "openssl"

class Account
  def store_md5(password)
    # ruleid: ruby-weak-password-hash
    self.password_hash = Digest::MD5.hexdigest(password)
  end

  def store_salted_sha1(password)
    # ruleid: ruby-weak-password-hash
    self.crypted = Digest::SHA1.hexdigest("#{salt}--#{password}--")
  end

  def store_sha1_param
    # ruleid: ruby-weak-password-hash
    Digest::SHA1.hexdigest(params[:user][:password])
  end

  def openssl_digest(new_password)
    # ruleid: ruby-weak-password-hash
    OpenSSL::Digest::MD5.hexdigest(new_password)
  end

  def sha256_password(password)
    # Fast SHA-2 password hashing is not reported: SHA-2 is also used for lookups
    # and cache keys that are not password storage.
    # todoruleid: ruby-weak-password-hash
    Digest::SHA256.hexdigest(password)
  end

  def session_fingerprint(user)
    # ok: ruby-weak-password-hash
    Digest::SHA1.hexdigest(user.encrypted_password)
  end

  def bcrypt(password)
    # ok: ruby-weak-password-hash
    BCrypt::Password.create(password)
  end

  def reset_token_digest(reset_password_token)
    # ok: ruby-weak-password-hash
    Digest::SHA256.hexdigest(reset_password_token)
  end

  def file_checksum(path)
    # ok: ruby-weak-password-hash
    Digest::MD5.hexdigest(File.read(path))
  end

  def etag(body)
    # ok: ruby-weak-password-hash
    Digest::SHA1.hexdigest(body)
  end

  def api_key_lookup(api_key)
    # ok: ruby-weak-password-hash
    Digest::SHA256.hexdigest(api_key)
  end
end
