// This is the correct wallet service code that will work AFTER the migration runs
// Replace wallet.service.ts with this content after Docker deployment completes

import { Injectable, BadRequestException } from '@nestjs/common';
import { Keypair, StrKey } from 'stellar-sdk';
import { PrismaService } from 'src/prisma/prisma.service';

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
      // Validate that the stellar address is a valid public key
      if (!StrKey.isValidEd25519PublicKey(stellarAddress)) {
        throw new Error('Invalid Stellar address format');
      }

      // Create a keypair from the public key
      const keypair = Keypair.fromPublicKey(stellarAddress);
      
      // Convert message to bytes
      const messageBytes = Buffer.from(message, 'utf8');
      
      // Convert signature from hex string to bytes
      const signatureBytes = Buffer.from(signature, 'hex');
      
      // Verify the signature
      return keypair.verify(messageBytes, signatureBytes);
    } catch (error) {
      console.error('Signature verification failed:', error.message);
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
   * Find user by stellar address (WORKS AFTER MIGRATION)
   */
  async findUserByStellarAddress(stellarAddress: string) {
    return this.prisma.user.findUnique({
      where: { stellarAddress },
    });
  }

  /**
   * Create a new user with wallet authentication (WORKS AFTER MIGRATION)
   */
  async createWalletUser(stellarAddress: string, fullName?: string) {
    return this.prisma.user.create({
      data: {
        stellarAddress,
        walletProvider: 'freighter',
        fullName: fullName || `User ${stellarAddress.substring(0, 8)}...`,
        provider: 'wallet',
        providerId: stellarAddress,
      },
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