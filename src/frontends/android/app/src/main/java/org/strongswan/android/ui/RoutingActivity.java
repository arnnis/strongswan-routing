/*
 * Copyright (C) 2026 strongSwan routing contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

package org.strongswan.android.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.strongswan.android.R;
import org.strongswan.android.logic.StrongSwanApplication;
import org.strongswan.android.routing.RoutingManager;
import org.strongswan.android.routing.RoutingRule;

import java.io.OutputStream;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executor;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.SwitchCompat;
import androidx.core.view.WindowCompat;

/**
 * v2ray-style routing screen: one on/off switch per geosite/geoip rule plus
 * a master switch, database versions, and DNS-list export helpers.
 *
 * IP rules ({@code geoip:*}) are merged into the VPN routes at connect time,
 * domain rules ({@code geosite:*}) work at the DNS layer (exportable filter
 * list + ad-blocking DNS helper). Changes apply to every profile and need a
 * reconnect to take effect.
 */
public class RoutingActivity extends AppCompatActivity
{
	private Executor mExecutor;
	private LinearLayout mRulesContainer;
	private SwitchCompat mMasterSwitch;
	private TextView mDbInfo;
	private List<RoutingRule> mRules;
	private RoutingRule mPendingExport;

	private final ActivityResultLauncher<Intent> mExportList = registerForActivityResult(
		new ActivityResultContracts.StartActivityForResult(),
		result -> {
			if (result.getResultCode() == RESULT_OK && result.getData() != null &&
				result.getData().getData() != null && mPendingExport != null)
			{
				exportToUri(mPendingExport, result.getData().getData());
			}
			mPendingExport = null;
		}
	);

	@Override
	protected void onCreate(Bundle savedInstanceState)
	{
		super.onCreate(savedInstanceState);
		setContentView(R.layout.routing_activity);
		WindowCompat.enableEdgeToEdge(getWindow());

		ActionBar actionBar = getSupportActionBar();
		if (actionBar != null)
		{
			actionBar.setDisplayHomeAsUpEnabled(true);
		}

		mExecutor = ((StrongSwanApplication)getApplication()).getExecutor();

		mMasterSwitch = findViewById(R.id.routing_master);
		mRulesContainer = findViewById(R.id.routing_rules);
		mDbInfo = findViewById(R.id.routing_db_info);

		mMasterSwitch.setChecked(RoutingManager.isMasterEnabled(this));
		mMasterSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
			RoutingManager.setMasterEnabled(this, isChecked);
			refreshEnabledStates();
			notifyReconnect();
		});

		reloadRules();
	}

	@Override
	protected void onResume()
	{
		super.onResume();
		/* refresh in case preferences changed elsewhere */
		if (mRules != null)
		{
			for (RoutingRule rule : mRules)
			{
				rule.setEnabled(RoutingManager.isRuleEnabled(this, rule));
			}
			mMasterSwitch.setChecked(RoutingManager.isMasterEnabled(this));
			refreshEnabledStates();
		}
	}

	@Override
	public boolean onOptionsItemSelected(MenuItem item)
	{
		if (item.getItemId() == android.R.id.home)
		{
			finish();
			return true;
		}
		return super.onOptionsItemSelected(item);
	}

	private void reloadRules()
	{
		mRules = RoutingManager.loadRules(this);
		mRulesContainer.removeAllViews();
		LayoutInflater inflater = LayoutInflater.from(this);
		for (RoutingRule rule : mRules)
		{
			mRulesContainer.addView(createRuleView(inflater, rule));
		}
		refreshEnabledStates();
		mExecutor.execute(() -> {
			final String info = RoutingManager.getDatabaseInfo(this);
			final int[] counts = new int[mRules.size()];
			for (int i = 0; i < mRules.size(); i++)
			{
				RoutingRule rule = mRules.get(i);
				if (rule.getKind() == RoutingRule.SelectorKind.GEOSITE)
				{
					counts[i] = RoutingManager.getRuleEntryCount(this, rule.getAssetFile());
				}
				else
				{
					counts[i] = -2;
				}
			}
			runOnUiThread(() -> {
				mDbInfo.setText(info);
				for (int i = 0; i < mRulesContainer.getChildCount(); i++)
				{
					View row = mRulesContainer.getChildAt(i);
					TextView entries = row.findViewById(R.id.rule_entries);
					if (entries != null && counts[i] != -2)
					{
						if (counts[i] >= 0)
						{
							entries.setText(getString(R.string.routing_entries,
								String.format(Locale.getDefault(), "%,d", counts[i])));
						}
						else
						{
							entries.setText(R.string.routing_entries_unknown);
						}
					}
				}
			});
		});
	}

	private View createRuleView(LayoutInflater inflater, RoutingRule rule)
	{
		View row = inflater.inflate(R.layout.routing_rule_item, mRulesContainer, false);

		TextView title = row.findViewById(R.id.rule_title);
		TextView tag = row.findViewById(R.id.rule_tag);
		TextView desc = row.findViewById(R.id.rule_desc);
		TextView enforcement = row.findViewById(R.id.rule_enforcement);
		TextView status = row.findViewById(R.id.rule_status);
		SwitchCompat toggle = row.findViewById(R.id.rule_switch);
		View dnsRow = row.findViewById(R.id.rule_dns_row);
		Button export = row.findViewById(R.id.rule_export);
		Button copyDns = row.findViewById(R.id.rule_copy_dns);

		title.setText(rule.getTitleRes());
		tag.setText(rule.getTag());
		desc.setText(rule.getDescriptionRes());
		enforcement.setText(rule.isRouteEnforced()
			? R.string.routing_enforcement_vpn
			: R.string.routing_enforcement_dns);

		toggle.setChecked(rule.isEnabled());
		toggle.setOnCheckedChangeListener((buttonView, isChecked) -> {
			rule.setEnabled(isChecked);
			RoutingManager.setRuleEnabled(this, rule.getId(), isChecked);
			notifyReconnect();
		});
		row.setTag(rule.getId());

		if (rule.getKind() == RoutingRule.SelectorKind.GEOSITE)
		{
			dnsRow.setVisibility(View.VISIBLE);
			export.setOnClickListener(v -> startExport(rule));
			if (RoutingManager.RULE_BLOCK_ADS.equals(rule.getId()))
			{
				copyDns.setVisibility(View.VISIBLE);
				copyDns.setOnClickListener(v -> copyAdblockDns());
				status.setVisibility(View.VISIBLE);
				status.setText(R.string.routing_adblock_dns_note);
			}
			else
			{
				copyDns.setVisibility(View.GONE);
			}
		}
		else
		{
			dnsRow.setVisibility(View.GONE);
		}
		return row;
	}

	private void refreshEnabledStates()
	{
		boolean master = mMasterSwitch.isChecked();
		for (int i = 0; i < mRulesContainer.getChildCount(); i++)
		{
			View row = mRulesContainer.getChildAt(i);
			SwitchCompat toggle = row.findViewById(R.id.rule_switch);
			if (toggle != null)
			{
				toggle.setEnabled(master);
			}
			View dnsRow = row.findViewById(R.id.rule_dns_row);
			if (dnsRow != null)
			{
				dnsRow.setEnabled(master);
				for (int c = 0; c < ((LinearLayout)dnsRow).getChildCount(); c++)
				{
					((LinearLayout)dnsRow).getChildAt(c).setEnabled(master);
				}
			}
		}
	}

	private void startExport(RoutingRule rule)
	{
		mPendingExport = rule;
		Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
		intent.addCategory(Intent.CATEGORY_OPENABLE);
		intent.setType("text/plain");
		intent.putExtra(Intent.EXTRA_TITLE, rule.getId() + ".txt");
		mExportList.launch(intent);
	}

	private void exportToUri(RoutingRule rule, android.net.Uri uri)
	{
		mExecutor.execute(() -> {
			long written = -1;
			try (OutputStream out = getContentResolver().openOutputStream(uri))
			{
				if (out != null)
				{
					written = RoutingManager.writeFilterList(this, rule, out);
				}
			}
			catch (Exception e)
			{
				e.printStackTrace();
			}
			final long result = written;
			runOnUiThread(() -> {
				if (result >= 0)
				{
					Toast.makeText(this, getString(R.string.routing_export_done,
						String.format(Locale.getDefault(), "%,d", result)), Toast.LENGTH_LONG).show();
				}
				else
				{
					Toast.makeText(this, R.string.routing_export_failed, Toast.LENGTH_LONG).show();
				}
			});
		});
	}

	private void copyAdblockDns()
	{
		ClipboardManager clipboard = (ClipboardManager)getSystemService(Context.CLIPBOARD_SERVICE);
		clipboard.setPrimaryClip(ClipData.newPlainText("dns", RoutingManager.ADBLOCK_DNS_SERVERS));
		Toast.makeText(this, R.string.routing_dns_copied, Toast.LENGTH_LONG).show();
	}

	private void notifyReconnect()
	{
		Toast.makeText(this, R.string.routing_reconnect_required, Toast.LENGTH_SHORT).show();
	}
}
