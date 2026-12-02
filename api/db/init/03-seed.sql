-- Synthetic seed data. Every value is invented. The fixed UUIDs let machine-client tokens
-- (Keycloak provider_id claim, added later) refer to a known provider organisation.
INSERT INTO providers (id, name, provider_type, registration_number, county, contact_email, registered_by) VALUES
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'Synthetic Riverside Clinic',   'CLINIC',   'SYN-REG-000001', 'Nairobi', 'riverside.claims@example.org', 'seed'),
  ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'Synthetic Highlands Hospital', 'HOSPITAL', 'SYN-REG-000002', 'Nakuru',  'highlands.claims@example.org', 'seed');

-- Synthetic payor registry (F-003). Codes match the payor_code claim in payor-system tokens.
INSERT INTO payors (code, name) VALUES
  ('PAYOR-SYN-001', 'Synthetic Payor Alpha'),
  ('PAYOR-SYN-002', 'Synthetic Payor Beta');
