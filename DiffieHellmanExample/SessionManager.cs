namespace DiffieHellmanExample
{
    internal static class SessionManager
    {
        public static Tuple<bool, byte[]> GetKey(HttpContext ctx, string sessionId)
        {
            bool success = ctx.Session.TryGetValue($"{sessionId}-key", out var value);

            return Tuple.Create(success, value);
        }
        public static void SetKey(HttpContext ctx, string sessionId, byte[] key) => ctx.Session.Set($"{sessionId}-key", key);
    }
}
