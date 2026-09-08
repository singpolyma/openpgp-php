<?php
use PHPUnit\Framework\TestCase;

require_once dirname(__FILE__).'/../lib/openpgp_crypt_symmetric.php';

class Php85BitLengthCompatibilityTest extends TestCase {
  public function testPreservesSerializedWidthWithoutFloatWarnings() {
    $cases = array(
      array('01', 1, '000101'),
      array('02', 2, '000202'),
      array('7f', 7, '00077f'),
      array('80', 8, '000880'),
      array('ff', 8, '0008ff'),
      array('0100', 9, '00090100'),
      array('00', 1, '000100'),
      array('0001', 9, '00090001'),
      array('00ff', 9, '000900ff'),
      array('000001', 17, '0011000001'),
    );
    set_error_handler(function ($severity, $message, $file, $line) {
      throw new ErrorException($message, 0, $severity, $file, $line);
    });
    try {
      foreach ($cases as $case) {
        $bytes = hex2bin($case[0]);
        $this->assertSame($case[1], OpenPGP::bitlength($bytes));
        $this->assertSame($case[2], bin2hex(pack('n', OpenPGP::bitlength($bytes)).$bytes));
      }
    } finally {
      restore_error_handler();
    }
  }
  public function testPreservesReferenceEnvelopeAndDecryptsLeadingZeroSessionKey() {
    $fixture = json_decode(file_get_contents(dirname(__FILE__).'/data/leading-zero-session-key.json'), true);
    $original = base64_decode($fixture['encrypted_message_base64']);
    $message = OpenPGP_Message::parse($original);
    $ciphertext = substr($message[0]->encrypted_data, 2);
    $this->assertSame("\0", $ciphertext[0]);
    set_error_handler(function ($severity, $message, $file, $line) {
      throw new ErrorException($message, 0, $severity, $file, $line);
    });
    try {
      $message[0]->encrypted_data = pack('n', OpenPGP::bitlength($ciphertext)).$ciphertext;
      $this->assertSame($fixture['expected_session_key_mpi_bits'], OpenPGP::bitlength($ciphertext));
      $this->assertSame($fixture['encrypted_session_key_mpi_hex'], bin2hex($message[0]->encrypted_data));
      $this->assertSame($original, $message->to_bytes());
      $secret = new OpenPGP_SecretKeyPacket(array_map('hex2bin', $fixture['key_hex']), 'RSA', $fixture['timestamp']);
      $decrypted = (new OpenPGP_Crypt_RSA($secret))->decrypt(OpenPGP_Message::parse($message->to_bytes()));
      $this->assertSame($fixture['plaintext'], $decrypted[0]->data);
      $this->assertSame($fixture['filename'], $decrypted[0]->filename);
    } finally {
      restore_error_handler();
    }
  }
}
