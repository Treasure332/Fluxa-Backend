import { Injectable, BadRequestException } from '@nestjs/common';
import { Keypair, StrKey } from 'stellar-sdk';
import { PrismaService } from 'src/prisma/prisma.service';
import { createHash } from 'crypto';

@Injectable()
export class WalletService {
  constructor(private prisma: PrismaService) {}

  /**
   * Generate a challenge message for wallet authentication
   * This message should be signed by the user's private key
   */
  generateChallenge(stellarAddress: string): string {
    const timestamp = Date.now();
    const domain = 'clipcash.app'; // Your app domain
    return `${domain}-auth-${stellarAddress}-${timestamp}`;
  }

  /**
   * Verify that a signature was created by the owner of the stellar address
   */
  verifySignature(stellarAddress: string, message: string, signature: string): boolean {
    try {
      console.log('🔍 Signature Verification Debug:');
      console.log('- Stellar Address:', stellarAddress);
      console.log('- Message:', message);
      console.log('- Signature:', signature);

      // Validate that the stellar address is a valid public key
      if (!StrKey.isValidEd25519PublicKey(stellarAddress)) {
        throw new Error('Invalid Stellar address format');
      }

      // Create a keypair from the public key
      const keypair = Keypair.fromPublicKey(stellarAddress);
      
      // Try multiple verification methods to find the correct one
      
      // Method 1: Standard Stellar message signing (with prefix + hash)
      try {
        const prefix = "Stellar Signed Message:\n";
        const prefixedMessage = prefix + message;
        const messageHash = createHash('sha256').update(prefixedMessage).digest();
        const signatureBytes = Buffer.from(signature, 'hex');
        
        console.log('🔄 Trying Method 1 (Standard Stellar):');
        console.log('- Prefixed Message:', prefixedMessage);
        console.log('- Message Hash (hex):', messageHash.toString('hex'));
        
        const result1 = keypair.verify(messageHash, signatureBytes);
        console.log('- Method 1 Result:', result1);
        
        if (result1) return true;
      } catch (e) {
        console.log('❌ Method 1 failed:', e.message);
      }

      // Method 2: Raw message verification (no prefix)
      try {
        const messageBytes = Buffer.from(message, 'utf8');
        const signatureBytes = Buffer.from(signature, 'hex');
        
        console.log('🔄 Trying Method 2 (Raw Message):');
        console.log('- Raw Message Bytes:', messageBytes.toString('hex'));
        
        const result2 = keypair.verify(messageBytes, signatureBytes);
        console.log('- Method 2 Result:', result2);
        
        if (result2) return true;
      } catch (e) {
        console.log('❌ Method 2 failed:', e.message);
      }

      // Method 3: Try base64 signature instead of hex
      try {
        const prefix = "Stellar Signed Message:\n";
        const prefixedMessage = prefix + message;
        const messageHash = createHash('sha256').update(prefixedMessage).digest();
        const signatureBytes = Buffer.from(signature, 'base64');
        
        console.log('🔄 Trying Method 3 (Base64 Signature):');
        console.log('- Signature as Base64:', signature);
        
        const result3 = keypair.verify(messageHash, signatureBytes);
        console.log('- Method 3 Result:', result3);
        
        if (result3) return true;
      } catch (e) {
        console.log('❌ Method 3 failed:', e.message);
      }

      console.log('❌ All verification methods failed');
      return false;
      
    } catch (error) {
      console.error('❌ Signature verification failed:', error.message);
      console.error('❌ Full error:', error);
      return false;
    }
  }

  /**
   * Validate challenge message
   */
  validateChallenge(message: string, stellarAddress: string): boolean {
    try {
      // Extract components from message: domain-auth-address-timestamp
      const parts = message.split('-');
      if (parts.length !== 4) return false;
      
      const [domain, auth, address, timestampStr] = parts;
      
      // Validate format
      if (domain !== 'clipcash.app' || auth !== 'auth' || address !== stellarAddress) {
        return false;
      }
      
      // Validate timestamp (should be within last 5 minutes)
      const timestamp = parseInt(timestampStr);
      const now = Date.now();
      const fiveMinutes = 5 * 60 * 1000;
      
      if (isNaN(timestamp) || now - timestamp > fiveMinutes) {
        return false;
      }
      
      return true;
    } catch (error) {
      console.error('Challenge validation failed:', error.message);
      return false;
    }
  }

  /**
   * Find user by stellar address
   */
  async findUserByStellarAddress(stellarAddress: string) {
    return this.prisma.user.findFirst({
      where: { 
        AND: [
          { provider: 'wallet' },
          { providerId: stellarAddress }
        ]
      },
    });
  }

  /**
   * Create a new user with wallet authentication  
   */
  async createWalletUser(stellarAddress: string) {
    // Generate anonymous username from stellar address
    const username = this.generateUsernameFromAddress(stellarAddress);
    
    return this.prisma.user.create({
      data: {
        // Use providerId as temporary storage for stellarAddress until migration runs
        provider: 'wallet',
        providerId: stellarAddress,
        walletProvider: 'freighter',
        username: username,
        fullName: null, // Completely anonymous
        email: null,
      } as any, // Temporary until Prisma client is regenerated
    });
  }

  /**
   * Generate a short, user-friendly username from stellar address
   */
  generateUsernameFromAddress(stellarAddress: string): string {
    // Take first 4 and last 4 characters of the address
    const prefix = stellarAddress.substring(0, 4);
    const suffix = stellarAddress.substring(stellarAddress.length - 4);
    return `stellar_${prefix}${suffix}`.toLowerCase();
  }

  /**
   * Validate stellar address format
   */
  isValidStellarAddress(address: string): boolean {
    try {
      return StrKey.isValidEd25519PublicKey(address);
    } catch {
      return false;
    }
  }
}