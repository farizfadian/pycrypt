"""
Tests for Jasypt-compatible encryptors.
"""

import pytest
from pycrypt import JasyptEncryptor, JasyptStrongEncryptor, is_encrypted


class TestJasyptEncryptor:
    """Tests for JasyptEncryptor (PBEWithMD5AndDES)."""
    
    def test_encrypt_decrypt_simple(self):
        """Test basic encryption and decryption."""
        enc = JasyptEncryptor("mySecretPassword")
        
        plaintext = "hello"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_with_spaces(self):
        """Test encryption with spaces."""
        enc = JasyptEncryptor("password")
        
        plaintext = "hello world"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_special_chars(self):
        """Test encryption with special characters."""
        enc = JasyptEncryptor("password")
        
        plaintext = "p@$$w0rd!#$%"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_unicode(self):
        """Test encryption with unicode."""
        enc = JasyptEncryptor("password")
        
        plaintext = "こんにちは"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_connection_string(self):
        """Test with connection string."""
        enc = JasyptEncryptor("password")
        
        plaintext = "jdbc:mysql://localhost:3306/mydb"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_with_prefix(self):
        """Test encryption with ENC(...) prefix."""
        enc = JasyptEncryptor("password")
        
        plaintext = "myDatabasePassword"
        encrypted = enc.encrypt_with_prefix(plaintext)
        
        assert is_encrypted(encrypted)
        
        decrypted = enc.decrypt_prefixed(encrypted)
        assert decrypted == plaintext
    
    def test_wrong_password(self):
        """Test decryption with wrong password never returns the plaintext."""
        # PBEWithMD5AndDES is CBC with padding and no authentication tag, so
        # the padding check (and UTF-8 decoding) is all that can notice a
        # wrong password.
        wrong = JasyptEncryptor("wrongPassword")

        # A stored value makes that check repeatable, because the salt is part
        # of the value. This is the Java Jasypt 1.9.3 value for "hello" that
        # GoCrypt's interop tests use; with this wrong password its padding is
        # always invalid.
        stored = "bLk+V1kO4Fe2jbl60zTdMg=="
        assert JasyptEncryptor("gocrypt-interop-2026").decrypt(stored) == "hello"
        with pytest.raises(ValueError):
            wrong.decrypt(stored)

        # With a fresh random salt, about 1 in 16,000 wrong-password attempts
        # passes both checks by chance and returns garbage with no error
        # (31 in 500,000 runs). Requiring an error here made this test fail
        # at random. What must never come back is the plaintext.
        encrypted = JasyptEncryptor("correctPassword").encrypt("secret")
        try:
            assert wrong.decrypt(encrypted) != "secret"
        except ValueError:
            pass
    
    def test_decrypt_map(self):
        """Test decrypting a map of values."""
        enc = JasyptEncryptor("mapPassword")
        
        enc_pass = enc.encrypt_with_prefix("dbPassword123")
        enc_key = enc.encrypt_with_prefix("apiKey456")
        
        config = {
            "host": "localhost",
            "port": "3306",
            "password": enc_pass,
            "api_key": enc_key,
        }
        
        decrypted = enc.decrypt_map(config)
        
        assert decrypted["host"] == "localhost"
        assert decrypted["password"] == "dbPassword123"
        assert decrypted["api_key"] == "apiKey456"
    
    def test_decrypt_all_in_string(self):
        """Test decrypting all ENC values in a string."""
        enc = JasyptEncryptor("stringPassword")
        
        enc1 = enc.encrypt_with_prefix("user123")
        enc2 = enc.encrypt_with_prefix("pass456")
        
        input_str = f"username={enc1}\npassword={enc2}"
        result = enc.decrypt_all_in_string(input_str)
        
        assert "username=user123" in result
        assert "password=pass456" in result
    
    def test_custom_iterations(self):
        """Test with custom iteration count."""
        enc = JasyptEncryptor("password", iterations=2000)
        
        plaintext = "test value"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext


class TestJasyptStrongEncryptor:
    """Tests for JasyptStrongEncryptor (PBEWithHmacSHA256AndAES_256)."""
    
    def test_encrypt_decrypt_simple(self):
        """Test basic encryption and decryption."""
        enc = JasyptStrongEncryptor("mySecretPassword")
        
        plaintext = "hello"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_with_spaces(self):
        """Test encryption with spaces."""
        enc = JasyptStrongEncryptor("password")
        
        plaintext = "hello world"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_special_chars(self):
        """Test encryption with special characters."""
        enc = JasyptStrongEncryptor("password")
        
        plaintext = "p@$$w0rd!#$%"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_unicode(self):
        """Test encryption with unicode."""
        enc = JasyptStrongEncryptor("password")
        
        plaintext = "こんにちは世界"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_long_text(self):
        """Test encryption with long text."""
        enc = JasyptStrongEncryptor("password")
        
        plaintext = "This is a much longer text for testing AES-256 encryption."
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_encrypt_with_prefix(self):
        """Test encryption with ENC(...) prefix."""
        enc = JasyptStrongEncryptor("strongPassword")
        
        plaintext = "sensitiveData"
        encrypted = enc.encrypt_with_prefix(plaintext)
        
        assert is_encrypted(encrypted)
        
        decrypted = enc.decrypt_prefixed(encrypted)
        assert decrypted == plaintext
    
    def test_custom_options(self):
        """Test with custom options."""
        enc = JasyptStrongEncryptor(
            "password",
            iterations=5000,
            salt_size=32
        )
        
        plaintext = "test"
        encrypted = enc.encrypt(plaintext)
        decrypted = enc.decrypt(encrypted)
        
        assert decrypted == plaintext
