using Microsoft.AspNetCore.Authentication.Cookies;
using JotGuard.Data;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
// SESSION MECHANISM: authentication cookie
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.HttpOnly = true;                               // HTTPONLY (XSS)
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;      // SECURE (HTTPS)
        o.Cookie.SameSite = SameSiteMode.Strict;                // SAMESITE (CSRF)
        o.ExpireTimeSpan = TimeSpan.FromMinutes(30);            // expiration policy
    });
builder.Services.AddAuthorization();

/* --------------- DATA SERVICES --------------- */
builder.Services.AddSingleton<DbConnectionFactory>();
builder.Services.AddScoped<UserRepository>();
builder.Services.AddScoped<NoteRepository>();

var app = builder.Build();

if (!app.Environment.IsDevelopment()) app.UseHsts();      // HSTS (ensure HTTPS)
app.UseHttpsRedirection();  // redirect to HTTPS
app.UseDefaultFiles();      // serve wwwroot/index.html at "/"
app.UseStaticFiles();       // serve at wwwroot
app.UseAuthentication();    // in order: who you are
app.UseAuthorization();     // what you can do
app.MapControllers();

app.Run();
