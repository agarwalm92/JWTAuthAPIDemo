using System.Collections.Concurrent;

namespace JWTAuthAPI.Services
{
    public interface IRefreshTokenService
    {
        string GenerateRefreshToken(string userId);
        bool ValidateRefreshToken(string userId, string refreshToken);
        void RevokeToken(string refreshToken);
    }
    public class RefreshTokenService : IRefreshTokenService
    {
        private static readonly ConcurrentDictionary<string, (string userId, DateTime expiry)> _refreshTokens = new();

        public string GenerateRefreshToken(string userId)
        {
            var token = Guid.NewGuid().ToString("N");
            _refreshTokens[token] = (userId, DateTime.UtcNow.AddDays(7));
            return token;
        }

        public bool ValidateRefreshToken(string userId, string refreshToken)
        {
            if (_refreshTokens.TryGetValue(refreshToken, out var info))
                return info.userId == userId && info.expiry > DateTime.UtcNow;
            return false;
        }

        public void RevokeToken(string refreshToken)
        {
            _refreshTokens.TryRemove(refreshToken, out _);
        }
    }
}
