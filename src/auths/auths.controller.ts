import {
  Controller,
  Post,
  Body,
  HttpCode,
  HttpStatus,
  UseGuards,
  Get,
  Req,
  Res,
} from '@nestjs/common';
import { Response } from 'express';
import { AuthsService } from './auths.service';
import {
  SignupDto,
  LoginDto,
  WalletSignupDto,
  WalletLoginDto,
  WalletChallengeDto,
} from './dtos/auths.dto';
import { AuthGuard } from '@nestjs/passport';
import { ConfigService } from '@nestjs/config';
import {
  ApiTags,
  ApiOperation,
  ApiResponse,
  ApiBody,
  ApiCookieAuth,
} from '@nestjs/swagger';

@ApiTags('Auth')
@Controller('auths')
export class AuthsController {
  constructor(
    private authsService: AuthsService,
    private config: ConfigService,
  ) {}

  @Post('signup')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Register a new user' })
  @ApiBody({ type: SignupDto })
  @ApiResponse({
    status: 201,
    description: 'User created. JWT cookies are set.',
  })
  @ApiResponse({ status: 409, description: 'Email already exists' })
  async signup(
    @Body() dto: SignupDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    return await this.authsService.signup(dto, res);
  }

  @Post('login')
  @UseGuards(AuthGuard('local'))
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Login with email and password' })
  @ApiBody({ type: LoginDto })
  @ApiResponse({
    status: 200,
    description: 'Login successful. JWT cookies are set.',
  })
  @ApiResponse({ status: 401, description: 'Invalid credentials' })
  async signin(
    @Body() dto: LoginDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    return await this.authsService.signin(dto, res);
  }

  // ==================== WALLET AUTHENTICATION ====================

  @Post('wallet/challenge')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Generate challenge message for Freighter wallet authentication',
    description:
      'Returns a challenge message that must be signed with the wallet private key. The challenge expires in 5 minutes.',
  })
  @ApiBody({ type: WalletChallengeDto })
  @ApiResponse({
    status: 200,
    description: 'Challenge generated successfully',
    schema: {
      example: {
        challenge:
          'clipcash.app-auth-GAHK7EEG2WWHVKDNT4CEQFZGKF2LGDSW2IVM4S5DP42RBW3K6BTODB4A-1672531200000',
        message: 'Sign this message with your Freighter wallet to authenticate',
        expiresIn: '5 minutes',
      },
    },
  })
  @ApiResponse({ status: 400, description: 'Invalid Stellar address format' })
  async walletChallenge(@Body() dto: WalletChallengeDto) {
    return this.authsService.generateWalletChallenge(dto.stellarAddress);
  }

  @Post('wallet/signup')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Register anonymously with Freighter wallet',
    description:
      'Sign up using only your Stellar wallet address and signature. No personal information required. User will be automatically redirected to dashboard on success.',
  })
  @ApiBody({ type: WalletSignupDto })
  @ApiResponse({
    status: 201,
    description:
      'Anonymous wallet user created successfully. JWT cookies are set and user should be redirected to dashboard.',
    schema: {
      example: {
        success: true,
        message: 'Wallet signup successful - redirecting to dashboard',
        user: {
          id: 123,
          stellarAddress:
            'GAHK7EEG2WWHVKDNT4CEQFZGKF2LGDSW2IVM4S5DP42RBW3K6BTODB4A',
          username: 'stellar_gahk7db4a',
          walletProvider: 'freighter',
        },
        redirect: '/dashboard',
      },
    },
  })
  @ApiResponse({
    status: 400,
    description: 'Invalid stellar address or signature',
  })
  @ApiResponse({ status: 401, description: 'Signature verification failed' })
  @ApiResponse({
    status: 409,
    description: 'User with this wallet address already exists',
  })
  async walletSignup(
    @Body() dto: WalletSignupDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    return await this.authsService.walletSignup(dto, res);
  }

  @Post('wallet/signin')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Sign in anonymously with Freighter wallet',
    description:
      'Authenticate using your Stellar wallet address and signature. User will be automatically redirected to dashboard on success.',
  })
  @ApiBody({ type: WalletLoginDto })
  @ApiResponse({
    status: 200,
    description:
      'Wallet signin successful. JWT cookies are set and user should be redirected to dashboard.',
    schema: {
      example: {
        success: true,
        message: 'Wallet signin successful - redirecting to dashboard',
        user: {
          id: 123,
          stellarAddress:
            'GAHK7EEG2WWHVKDNT4CEQFZGKF2LGDSW2IVM4S5DP42RBW3K6BTODB4A',
          username: 'stellar_gahk7db4a',
          walletProvider: 'freighter',
        },
        redirect: '/dashboard',
      },
    },
  })
  @ApiResponse({
    status: 400,
    description: 'Invalid stellar address or expired challenge',
  })
  @ApiResponse({
    status: 401,
    description: 'No account found or signature verification failed',
  })
  async walletSignin(
    @Body() dto: WalletLoginDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    return await this.authsService.walletSignin(dto, res);
  }

  // ==================== GOOGLE OAUTH ====================

  @Get('google')
  @UseGuards(AuthGuard('google'))
  @ApiOperation({ summary: 'Initiate Google OAuth2 login flow' })
  @ApiResponse({ status: 302, description: 'Redirects to Google login page' })
  async googleAuth(@Req() req) {}

  @Get('google/callback')
  @UseGuards(AuthGuard('google'))
  @ApiOperation({
    summary: 'Google OAuth2 callback — handled automatically by Google',
  })
  @ApiResponse({
    status: 302,
    description: 'Redirects to frontend dashboard on success',
  })
  async googleAuthCallback(
    @Req() req,
    @Res({ passthrough: true }) res: Response,
  ) {
    try {
      const user = req.user;
      if (!user) throw new Error('No user returned from Google');
      this.authsService.signToken(user.id, res);
      const frontendUrl =
        this.config.get<string>('FRONTEND_URL') ?? 'http://localhost:3000';
      return res.redirect(`${frontendUrl}/dashboard`);
    } catch (error) {
      const frontendUrl =
        this.config.get<string>('FRONTEND_URL') ?? 'http://localhost:3000';
      return res.redirect(`${frontendUrl}/login?error=google_failed`);
    }
  }

  @Post('logout')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Logout — clears JWT cookies' })
  @ApiResponse({ status: 200, description: 'Logged out successfully' })
  async logout(@Res({ passthrough: true }) res: Response) {
    const cookieOptions = {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict' as const,
    };
    res.clearCookie('access_token', cookieOptions);
    res.clearCookie('refresh_token', cookieOptions);
    return { success: true, message: 'Logged out successfully' };
  }

  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Refresh access token using refresh_token cookie' })
  @ApiResponse({ status: 200, description: 'New access token cookie set' })
  @ApiResponse({ status: 401, description: 'Invalid or expired refresh token' })
  async refresh(@Req() req, @Res({ passthrough: true }) res: Response) {
    return this.authsService.refresh(req, res);
  }
}
