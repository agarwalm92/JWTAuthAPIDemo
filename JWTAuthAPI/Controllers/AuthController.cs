using JWTAuthAPI.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using static JWTAuthAPI.DTO.DTOClass;

namespace JWTAuthAPI.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly IJwtService _jwtService;
        private readonly IRefreshTokenService _refreshService;

        public AuthController(IJwtService jwtService, IRefreshTokenService refreshService)
        {
            _jwtService = jwtService;
            _refreshService = refreshService;
        }

        [HttpPost("login")]
        public IActionResult Login([FromBody] LoginRequest req)
        {
            // Dummy validation
            if (req.Username == "admin" && req.Password == "pass")
            {
                var accessToken = _jwtService.GenerateAccessToken(req.Username);
                var refreshToken = _refreshService.GenerateRefreshToken(req.Username);

                return Ok(new TokenResponse
                {
                    AccessToken = accessToken,
                    RefreshToken = refreshToken
                });
            }
            return Unauthorized();
        }

        [HttpPost("refresh")]
        public IActionResult Refresh([FromBody] RefreshRequest req)
        {
            if (_refreshService.ValidateRefreshToken(req.UserId, req.RefreshToken))
            {
                var newAccessToken = _jwtService.GenerateAccessToken(req.UserId);
                var newRefreshToken = _refreshService.GenerateRefreshToken(req.UserId);
                _refreshService.RevokeToken(req.RefreshToken);

                return Ok(new TokenResponse
                {
                    AccessToken = newAccessToken,
                    RefreshToken = newRefreshToken
                });
            }
            return Unauthorized("Invalid or expired refresh token");
        }

        [Authorize]
        [HttpPost("logout")]
        public IActionResult Logout([FromBody] RefreshRequest req)
        {
            _refreshService.RevokeToken(req.RefreshToken);
            return Ok("Logged out successfully");
        }
    } 
}
