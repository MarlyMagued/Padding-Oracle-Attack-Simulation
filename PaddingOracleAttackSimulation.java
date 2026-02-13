
/**
 * Disclaimer: 
 * This code is for illustration purposes.
 * Do not use in real-world deployments.
 */

public class PaddingOracleAttackSimulation {

	private static class Sender {
		private byte[] secretKey;
		private String secretMessage = "Top secret!";

		public Sender(byte[] secretKey) {
			this.secretKey = secretKey;
		}

		// This will return both iv and ciphertext
		public byte[] encrypt() {
			return AESDemo.encrypt(secretKey, secretMessage);
		}
	}

	private static class Receiver {
		private byte[] secretKey;

		public Receiver(byte[] secretKey) {
			this.secretKey = secretKey;
		}

		// Padding Oracle (Notice the return type)
		public boolean isDecryptionSuccessful(byte[] ciphertext) {
			return AESDemo.decrypt(secretKey, ciphertext) != null;
		}
	}

	public static class Adversary {

		// This is where you are going to develop the attack
		// Assume you cannot access the key. 
		// You shall not add any methods to the Receiver class.
		// You only have access to the receiver's "isDecryptionSuccessful" only. 
		public String extractSecretMessage(Receiver receiver, byte[] ciphertext) {
			
			byte[] iv = AESDemo.extractIV(ciphertext);
			byte[] ciphertextBlocks = AESDemo.extractCiphertextBlocks(ciphertext);


			int start_of_padding = -1;
			int number_of_padded_bytes = 0;
			byte[] round_function_output = new byte[iv.length];
			byte [] original_msg = new byte[iv.length];
			boolean result;

			// make a copy of iv to restore later
			byte[] modified_iv = new byte[iv.length];
			System.arraycopy(iv, 0, modified_iv, 0, iv.length); 

			// Find the first byte where padding starts
			for (int i=0; i<iv.length; i++) {

				modified_iv[i] = (byte) (0x00); // alter byte
				result = receiver.isDecryptionSuccessful(AESDemo.prepareCiphertext(modified_iv, ciphertextBlocks));//decrypt after altering the byte

				//if decryption fails, we found the start of padding
				if (result == false) {
					start_of_padding = i;
					number_of_padded_bytes = 16 - start_of_padding;

					for (int j = start_of_padding; j < ciphertextBlocks.length; j++) {
						round_function_output[j] = (byte) (iv[j] ^ (byte) number_of_padded_bytes);
						original_msg[j] = (byte) (round_function_output[j] ^ iv[j]);
					}
					break;
				}				
			} 
			
			
			
			
			for (int new_padding_value = number_of_padded_bytes + 1 ; new_padding_value <= 16; new_padding_value++) {
				int target_byte_index = iv.length - new_padding_value;

				//update value of modified_iv after discovering the round function values
				for (int m = iv.length-1; m > target_byte_index ; m--) 
                    	modified_iv[m] = (byte) (round_function_output[m] ^ (byte) new_padding_value);

                for (int guess = 0; guess < 256; guess++) {
                   
                    modified_iv[target_byte_index] = (byte) guess; // alter byte
                    result = receiver.isDecryptionSuccessful(AESDemo.prepareCiphertext(modified_iv, ciphertextBlocks));	//decrypt after altering the byte

                    if (result) {
                        round_function_output[target_byte_index] = (byte) (guess ^ new_padding_value);
                        original_msg[target_byte_index] = (byte) (round_function_output[target_byte_index] ^ iv[target_byte_index]);
                        break;
                    }
                }
            }

			
            /*System.out.println( "Start of padding at index: " + start_of_padding );
            System.out.println( "Round function output: " + AESDemo.toHex(round_function_output) );
            System.out.println( "Original message: " + AESDemo.toHex(original_msg) );*/


			// remove padding
			int messageLength = 16 - number_of_padded_bytes;
			byte[] final_msg = new byte[messageLength];
			System.arraycopy(original_msg, 0, final_msg, 0, messageLength);


			return new String(final_msg);
			//return null;
            
		}
	}

	public static void main(String[] args) {

		byte[] secretKey = AESDemo.keyGen();
		Sender sender = new Sender(secretKey);
		Receiver receiver = new Receiver(secretKey);
		
		// The adversary does not have the key
		Adversary adversary = new Adversary();

		// Now, let's get some valid encryption from the sender
		byte[] ciphertext = sender.encrypt();

		// The adversary  got the encrypted message from the network.
		// The adversary's goal is to extract the message without knowing the key.
		String message = adversary.extractSecretMessage(receiver, ciphertext);

		System.out.println("Extracted message = " + message);
	}
}