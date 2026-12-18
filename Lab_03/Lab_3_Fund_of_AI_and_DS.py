# ---
# jupyter:
#   jupytext:
#     text_representation:
#       extension: .py
#       format_name: light
#       format_version: '1.5'
#       jupytext_version: 1.17.3
#   kernelspec:
#     display_name: Python 3 (ipykernel)
#     language: python
#     name: python3
# ---

# + [markdown] id="iqBddG9ogLab"
# #Lab-3 - NSL-KDD EDA

# + [markdown] id="JcfG0QNyRYKX"
# The NSL-KDD dataset is an improved version of the classic KDD Cup 1999 intrusion detection dataset. It contains ~125,973 network connections captured from a military network simulation, labeled as normal or specific attack types (DoS, Probe, R2L, U2R). Original URL - https://ieee-dataport.org/documents/nsl-kdd-0
#
# **This dataset is created by reducing the original dataset's features.**
#
# protocol_type: The network protocol used for the connection (e.g., TCP, UDP, ICMP).
#
# service: The destination network service (e.g., HTTP, SMTP, FTP, Private, etc.).
#
# flag: The status of the connection (e.g., SF for normal established connection, S0 for connection attempt seen but no reply, SF, S0, REJ, RSTO).
#
# src_bytes: Number of data bytes sent from the source to the destination.
#
# dst_bytes: Number of data bytes sent from the destination back to the source.
#
# hot: Number of "hot" indicators (e.g., entering a sensitive directory or running programs, root access attempts, file access).
#
# num_failed_logins: Count of failed login attempts (useful for identifying Brute Force attacks).
#
# count: Number of connections to the same host as the current connection in the past two seconds.
#
# serror_rate: The percentage of connections that had "SYN" errors (indicative of SYN Flood attacks).
#
# diff_srv_rate: The percentage of connections to different services within the same host.
#
# dst_host_srv_count: The number of connections to the same service on the destination host.
#
# attack: The label identifying the connection.
#
#     normal: Legitimate traffic.
#
#     anomaly: Malicious traffic (this version groups various attack types like DoS, Probe, R2L, and U2R into this single category).
#

# + [markdown] id="P-3x_SDhVhYr"
# #Business Objective
#  Build reliable anomaly detectors. EDA identifies data pollution for ML readiness.

# + [markdown] id="KY_dSwzLjKJB"
# Please write your required code in this notebook. At the end of the lab upload your notebook with code/result in Brightspace Quiz.
#

# + [markdown] id="Q2PVbXy2h6wt"
# **Why This Matters**
#
# Network intrusion detection systems process billions of connections daily. Poor data quality → false alarms (alert fatigue) or missed attacks (security breaches). This EDA determines if NSL-KDD is production-ready or needs cleaning.

# + id="7pbR9ywf8DJt"
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns

# + [markdown] id="mtnXAfyZiaf2"
# What are your data science goals for this dataset before you begin based on the given business objective?
#
#
#
# **Goal 1** -  
#
# **Goal 2** -
#
# **Goal 3** -
#

# + id="M-augVABVOy-"
df = pd.read_csv('nsl_kdd_reduced.csv')
# -

df.shape

df.dtypes

df.head()

print(df['attack'].unique())   

# +
fig, ax = plt.subplots()

# Bar chart
df['attack'].value_counts().plot(kind='bar', ax=ax, color=['green', 'red'])
ax.set_title('Distribution of Attacks', fontsize=14, fontweight='bold')
ax.set_xlabel('Attack')
ax.set_ylabel('Count')
ax.tick_params(axis='x', rotation=0)

plt.tight_layout()
plt.show()
# -

df['protocol_type'].isnull().sum()

df['protocol_type'].unique()

df['protocol_type'].value_counts()

df[df['protocol_type'] == '?']

df[df.duplicated()].value_counts()

# +
src_bytes = df['src_bytes']

print(src_bytes.mean())
print(src_bytes.median())
# -

plt.figure()
df.boxplot(column='count')
plt.show()

# +
anomaly_services = set(df[df['attack'] == 'anomaly']['service'].unique())
normal_services = set(df[df['attack'] == 'normal']['service'].unique())

normal_services - anomaly_services 
df[df['service'] == 'ctf']
# -

sns.boxplot(data=df, x='attack', y='hot')

ct = pd.crosstab(df['hot'], df['attack'], normalize='index') * 100
ct.plot(kind='line', color=['red', 'blue'])


df['attack'].value_counts()

# +
ct = pd.crosstab(df['protocol_type'], df['attack'], normalize='index') * 100

ct.plot(kind='bar', color=['red', 'blue'])

plt.tight_layout()
plt.show()

