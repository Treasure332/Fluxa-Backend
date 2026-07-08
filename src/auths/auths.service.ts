import {
  Injectable,
  UnauthorizedException,
  InternalServerErrorException,
  ConflictException,
  BadRequestException,
} from '@nestjs/common';
import { Response, Request } from 'express';
import { PrismaService } from 'src/prisma/prisma.service';
import { SignupDto, LoginDto, WalletSignupDto, WalletLoginDto } from './dtos/auths.dto';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import * as argon2 from 'argon2';
import { WalletService } from './services/wallet.service';

@Injectable()
export class AuthsService {
  constructor(
    private prisma: PrismaService,
    private config: ConfigService,
    private jwt: JwtService,
    private walletService: WalletService,
  ) { }

  async signup(dto: SignupDto, res: Response) {
    try {
      const hash = await argon2.hash(dto.password);
      const user = await this.prisma.user.create({
        data: {
          fullName: dto.fullName,
          email: dto.email,
          password: hash,
          provider: 'local',
        },
      });
      this.setTokenCookies(user.id, res);
      return { success: true, message: 'Signup successful' };
    } catch (error: any) {
      if (error.code === 'P2002') throw new ConflictException('Email already exists');
      throw new InternalServerErrorException('Signup failed');
    }
  }

  async signin(dto: LoginDto, res: Response) {
    const user = await this.prisma.user.findUnique({ where: { email: dto.email } });
    if (!user || !user.password) throw new UnauthorizedException('Invalid credentials');

    const isMatch = await argon2.verify(user.password, dto.password);
    if (!isMatch) throw new UnauthorizedException('Invalid credentials');

    this.setTokenCookies(user.id, res);
    return { success: true, message: 'Login successful' };
  }

  async refresh(req: Request, res: Response) {
    const refreshToken = req.cookies?.refresh_token;
    if (!refreshToken) throw new UnauthorizedException('No refresh token');

    const secret = this.config.get<string>('JWT_REFRESH_SECRET');
    if (!secret) throw new InternalServerErrorException('JWT refresh secret not configured');

    try {
      const payload = this.jwt.verify(refreshToken, { secret }) as { sub: number };
      const user = await this.prisma.user.findUnique({ where: { id: payload.sub } });
      if (!user) throw new UnauthorizedException('User not found');

      this.setTokenCookies(user.id, res);
      return { success: true, message: 'Token refreshed' };
    } catch {
      throw new UnauthorizedException('Invalid or expired refresh token');
    }
  }

  // ==================== WALLET AUTHENTICATION ====================

  /**
   * Generate a challenge message for wallet authentication
   */
  generateWalletChallenge(stellarAddress: string) {
    if (!this.walletService.isValidStellarAddress(stellarAddress)) {
      throw new BadRequestException('Invalid Stellar address format');
    }
    
    const challenge = this.walletService.generateChallenge(stellarAddress);
    return { 
      challenge, 
      message: 'Sign this message with your Freighter wallet to authenticate',
      expiresIn: '5 minutes'
    };
  }

  /**
   * Sign up a new user using wallet authentication
   */
  async walletSignup(dto: WalletSignupDto, res: Response) {
    try {
      // Validate stellar address format
      if (!this.walletService.isValidStellarAddress(dto.stellarAddress)) {
        throw new BadRequestException('Invalid Stellar address format');
      }

      // Check if user already exists
      const existingUser = await this.walletService.findUserByStellarAddress(dto.stellarAddress);
      if (existingUser) {
        throw new ConflictException('User with this wallet address already exists');
      }

      // Validate the challenge message
      if (!this.walletService.validateChallenge(dto.message, dto.stellarAddress)) {
        throw new BadRequestException('Invalid or expired challenge message');
      }

      // Verify the signature
      const isValidSignature = this.walletService.verifySignature(
        dto.stellarAddress,
        dto.message,
        dto.signature
      );

      if (!isValidSignature) {
        throw new UnauthorizedException('Invalid signature - wallet verification failed');
      }

      // Create new anonymous user
      const user = await this.walletService.createWalletUser(dto.stellarAddress);
      
      // Set authentication cookies
      this.setTokenCookies(user.id, res);
      
      return { 
        success: true, 
        message: 'Wallet signup successful - redirecting to dashboard',
        user: {
          id: user.id,
          stellarAddress: user.stellarAddress || dto.stellarAddress,
          username: user.username,
          walletProvider: user.walletProvider
        },
        redirect: '/dashboard'
      };
    } catch (error: any) {
      if (error instanceof BadRequestException || 
          error instanceof ConflictException || 
          error instanceof UnauthorizedException) {
        throw error;
      }
      console.error('Wallet signup error:', error);
      throw new InternalServerErrorException('Wallet signup failed');
    }
  }

  /**
   * Sign in a user using wallet authentication
   */
  async walletSignin(dto: WalletLoginDto, res: Response) {
    try {
      // Validate stellar address format
      if (!this.walletService.isValidStellarAddress(dto.stellarAddress)) {
        throw new BadRequestException('Invalid Stellar address format');
      }

      // Find user by stellar address
      const user = await this.walletService.findUserByStellarAddress(dto.stellarAddress);
      if (!user) {
        throw new UnauthorizedException('No account found for this wallet address');
      }

      // Validate the challenge message
      if (!this.walletService.validateChallenge(dto.message, dto.stellarAddress)) {
        throw new BadRequestException('Invalid or expired challenge message');
      }

      // Verify the signature
      const isValidSignature = this.walletService.verifySignature(
        dto.stellarAddress,
        dto.message,
        dto.signature
      );

      if (!isValidSignature) {
        throw new UnauthorizedException('Invalid signature - wallet verification failed');
      }

      // Set authentication cookies
      this.setTokenCookies(user.id, res);
      
      return { 
        success: true, 
        message: 'Wallet signin successful - redirecting to dashboard',
        user: {
          id: user.id,
          stellarAddress: user.stellarAddress || dto.stellarAddress,
          username: user.username,
          walletProvider: user.walletProvider
        },
        redirect: '/dashboard'
      };
    } catch (error: any) {
      if (error instanceof BadRequestException || 
          error instanceof UnauthorizedException) {
        throw error;
      }
      console.error('Wallet signin error:', error);
      throw new InternalServerErrorException('Wallet signin failed');
    }
  }

  async ValidateOAuthUsers(oauthData: {
    email: string;
    provider: string;
    providerId: string;
    fullName?: string;
  }) {
    let user = await this.prisma.user.findUnique({
      where: {
        provider_providerId: {
          provider: oauthData.provider,
          providerId: oauthData.providerId,
        },
      },
    });

    if (!user) {
      user = await this.prisma.user.create({
        data: {
          email: oauthData.email,
          fullName: oauthData.fullName || 'OAuth User',
          provider: oauthData.provider,
          providerId: oauthData.providerId,
        },
      });
    } else {
      user = await this.prisma.user.update({
        where: { id: user.id },
        data: {
          provider: oauthData.provider,
          providerId: oauthData.providerId,
          fullName: oauthData.fullName || user.fullName,
        },
      });
    }

    return user;
  }

  async validateUser(email: string, password: string): Promise<any> {
    const user = await this.prisma.user.findUnique({ where: { email } });
    if (user && user.password) {
      const isMatch = await argon2.verify(user.password, password);
      if (isMatch) {
        const { password, ...result } = user;
        return result;
      }
    }
    return null;
  }

  // Sets both access token (15m) and refresh token (7d) as HTTP-only cookies
  setTokenCookies(userId: number, res: Response): void {
    const secret = this.config.get<string>('JWT_SECRET_KEY');
    const refreshSecret = this.config.get<string>('JWT_REFRESH_SECRET');

    if (!secret || !refreshSecret) {
      throw new InternalServerErrorException('JWT secrets not configured');
    }

    const isProduction = process.env.NODE_ENV === 'production';
    const payload = { sub: userId };

    const accessToken = this.jwt.sign(payload, { expiresIn: '15m', secret });
    const refreshToken = this.jwt.sign(payload, { expiresIn: '7d', secret: refreshSecret });

    res.cookie('access_token', accessToken, {
      httpOnly: true,
      secure: isProduction,
      sameSite: 'strict',
      maxAge: 15 * 60 * 1000,         // 15 minutes
    });

    res.cookie('refresh_token', refreshToken, {
      httpOnly: true,
      secure: isProduction,
      sameSite: 'strict',
      maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
    });
  }

  // Keep old name as alias so Google OAuth callback still works
  signToken(userId: number, res: Response): void {
    this.setTokenCookies(userId, res);
  }
}