var builder = WebApplication.CreateBuilder(args);

// Configure CORS
string allowedClients = builder.Configuration["AllowedClients"].ToString();
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(builder =>
    {
        builder.WithOrigins(allowedClients);
        builder.AllowAnyMethod();
        builder.AllowAnyHeader();
        builder.AllowCredentials();
    });
});

builder.Services.AddControllers();

// Configure session
builder.Services.AddDistributedMemoryCache();

// Session are used to store the shared keys
builder.Services.AddSession(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.None;
    options.IdleTimeout = TimeSpan.FromMinutes(15);
});

var app = builder.Build();

// Configure the HTTP request pipeline.

app.UseHttpsRedirection();
app.UseCors();

app.UseSession();
app.UseAuthorization();

app.MapControllers();

app.Run();
