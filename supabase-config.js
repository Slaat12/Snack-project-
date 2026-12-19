/* Public Supabase project settings.
   Replace both placeholders with your Supabase Project URL and anon/public key.
   Never put a service_role key in this file. */
window.SNACK_SUPABASE_URL = "YOUR_SUPABASE_PROJECT_URL";
window.SNACK_SUPABASE_ANON_KEY = "YOUR_SUPABASE_ANON_KEY";

if (
  window.supabase &&
  window.SNACK_SUPABASE_URL.startsWith("https://") &&
  !window.SNACK_SUPABASE_URL.includes("YOUR_") &&
  window.SNACK_SUPABASE_ANON_KEY &&
  !window.SNACK_SUPABASE_ANON_KEY.includes("YOUR_")
) {
  window.snackSupabase = window.supabase.createClient(
    window.SNACK_SUPABASE_URL,
    window.SNACK_SUPABASE_ANON_KEY
  );
}
