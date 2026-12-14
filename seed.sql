BEGIN;

-- Roles
INSERT INTO roles (role_name, description, is_system_role) VALUES
 ('Admin',      'System administrator with full access',        TRUE),
 ('IT Admin',   'IT operations administrator',                   TRUE),
 ('IT Engineer','Handles assigned tickets and assets',           TRUE),
 ('Employee',   'Standard requester',                            TRUE)
ON CONFLICT (role_name) DO NOTHING;

-- Permissions (examples; extend as needed)
INSERT INTO permissions (permission_key, description) VALUES
 ('user:create','Create users'),
 ('user:update','Update users'),
 ('user:read',  'Read user data'),
 ('ticket:create','Create tickets'),
 ('ticket:assign','Assign tickets'),
 ('ticket:update','Update tickets'),
 ('ticket:read','Read tickets'),
 ('asset:create','Create assets'),
 ('asset:assign','Assign assets'),
 ('asset:read', 'Read assets'),
 ('sla:manage', 'Manage SLA policies'),
 ('audit:read', 'Read audit logs'),
 ('finance:read','Read finance records')
ON CONFLICT (permission_key) DO NOTHING;

-- Role → permission mapping
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.role_id, p.permission_id
FROM roles r CROSS JOIN permissions p
WHERE (r.role_name = 'Admin')
   OR (r.role_name = 'IT Admin'  AND p.permission_key NOT LIKE 'finance:%')
   OR (r.role_name = 'IT Engineer' AND p.permission_key IN
        ('ticket:read','ticket:update','asset:read','asset:assign','user:read'))
   OR (r.role_name = 'Employee' AND p.permission_key IN
        ('ticket:create','ticket:read','asset:read'))
ON CONFLICT DO NOTHING;

-- Ticket priorities
INSERT INTO ticket_priorities (priority_name, weight) VALUES
 ('Low',1),('Medium',2),('High',3),('Critical',4)
ON CONFLICT (priority_name) DO NOTHING;

-- Ticket statuses
INSERT INTO ticket_statuses (status_name, is_terminal, sort_order) VALUES
 ('New',           FALSE, 1),
 ('Open',          FALSE, 2),
 ('In Progress',   FALSE, 3),
 ('Pending User',  FALSE, 4),
 ('Resolved',      TRUE,  5),
 ('Closed',        TRUE,  6),
 ('Cancelled',     TRUE,  7)
ON CONFLICT (status_name) DO NOTHING;

-- Ticket categories
INSERT INTO ticket_categories (category_name, description) VALUES
 ('Hardware','Laptop, desktop, peripherals'),
 ('Software','Applications and licenses'),
 ('Network','Connectivity and VPN'),
 ('Access','Accounts and permissions'),
 ('Email','Mailbox and distribution lists'),
 ('Other','Anything else')
ON CONFLICT (category_name) DO NOTHING;

-- Asset statuses
INSERT INTO asset_statuses (status_name, is_assignable, sort_order) VALUES
 ('In Stock', TRUE, 1),
 ('In Use',   TRUE, 2),
 ('In Repair',FALSE,3),
 ('Retired',  FALSE,4),
 ('Lost',     FALSE,5)
ON CONFLICT (status_name) DO NOTHING;

-- Asset categories
INSERT INTO asset_categories (category_name, description) VALUES
 ('Laptop','Portable computers'),
 ('Desktop','Desktop computers'),
 ('Monitor','Displays'),
 ('Printer','Printing devices'),
 ('Networking','Routers, switches, APs'),
 ('Mobile','Phones and tablets'),
 ('Peripheral','Keyboards, mice, docks'),
 ('Other','Miscellaneous')
ON CONFLICT (category_name) DO NOTHING;

-- Expense categories
INSERT INTO expense_categories (category_name, description) VALUES
 ('Hardware','Asset purchases'),
 ('Software','Licenses and subscriptions'),
 ('Services','Vendors and support'),
 ('Travel','Business travel'),
 ('Other','Miscellaneous')
ON CONFLICT (category_name) DO NOTHING;

COMMIT;